/*
 * Copyright (c) 2009-2017  Red Hat, Inc.
 *
 * Author(s):
 *  Vadim Rozenfeld <vrozenfe@redhat.com>
 *
 * Copyright 2010-2012 Novell, Inc.
 * Copyright 2012-2026 SUSE LLC
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met :
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and / or other materials provided with the distribution.
 * 3. Neither the names of the copyright holders nor the names of their
 *    contributors may be used to endorse or promote products derived from
 *    this software without specific prior written permission.
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
 * PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS;
 * OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
 * OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF
 * ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "virtio_balloon.h"

static void
InsertHeadMdl(virtio_bln_mdl_list_t *mdl_list, PMDL mdl)
{
    mdl->Next = mdl_list->head;
    mdl_list->head = mdl;

    if (mdl_list->tail == NULL) {
        mdl_list->tail = mdl;
    }
}

static void
InsertTailMdl(virtio_bln_mdl_list_t *mdl_list, PMDL mdl)
{
    if (mdl_list->tail) {
        mdl_list->tail->Next = mdl;
    }
    mdl_list->tail = mdl;
    mdl->Next = NULL;

    if (mdl_list->head == NULL) {
        mdl_list->head = mdl;
    }
}

static void
balloon_add_mdl_to_list(vbln_dev_extn_t *fdx,
    PMDL mdl,
    virtio_bln_pfn_t pfn)
{
    /* Lowmem is re-populated first, so highmem pages go at list tail. */
    if (PfnHighMem(pfn)) {
        InsertTailMdl(&fdx->mdl_list, mdl);
        fdx->high_mem_pages++;
    } else {
        InsertHeadMdl(&fdx->mdl_list, mdl);
        fdx->low_mem_pages++;
    }
}

static PMDL
balloon_remove_mdl_from_list(vbln_dev_extn_t *fdx)
{
    PMDL mdl;

    mdl = NULL;
    if (fdx->mdl_list.head) {
        mdl = fdx->mdl_list.head;
        fdx->mdl_list.head = fdx->mdl_list.head->Next;
        mdl->Next = NULL;
        if (fdx->mdl_list.head == NULL) {
            fdx->mdl_list.tail = NULL;
        }
        if (PfnHighMem((MmGetMdlPfnArray(mdl)[0]))) {
            fdx->high_mem_pages--;
        } else {
            fdx->low_mem_pages--;
        }
    }
    return mdl;
}

static void
virtio_bln_free_mdl_list(PMDL mdl_head)
{
    PMDL mdl;

    while (mdl_head) {
        mdl = mdl_head;
        mdl_head = mdl_head->Next;
        MmFreePagesFromMdl(mdl);
        ExFreePool(mdl);
    }
}

static void
virtio_bln_tell_host(vbln_dev_extn_t *fdx,
    virtio_queue_t *q,
    KEVENT *kevent)
{
    virtio_buffer_descriptor_t sg;
    PHYSICAL_ADDRESS phys_addr;
    NTSTATUS            status;
    LARGE_INTEGER       timeout = {0};

    if (fdx->pnpstate == SurpriseRemovePending) {
        /* The device is gone, nobody will answer. */
        return;
    }

    phys_addr = MmGetPhysicalAddress(fdx->pfn_list);
    sg.phys_addr = phys_addr.QuadPart;
    sg.len =  sizeof(fdx->pfn_list[0]) * fdx->num_pfns;

    vq_add_buf(q, &sg, 1, 0, fdx);
    vq_kick(q);

    timeout.QuadPart = Int32x32To64(1000, -10000);
    RPRINTK(DPRTL_INT, ("%s: waiting for event %p\n",
                        VDEV_DRIVER_NAME, kevent));
    status = KeWaitForSingleObject (
        kevent,
        Executive,
        KernelMode,
        FALSE,
        &timeout);
    RPRINTK(DPRTL_INT, ("%s: done waiting for event %p\n",
                        VDEV_DRIVER_NAME, kevent));

    if (STATUS_TIMEOUT == status) {
        PRINTK(("%s: Timed out waiting for balloon update.\n",
                VDEV_DRIVER_NAME));
    }
}

virtio_bln_ulong_t
virtio_bln_free_pages(vbln_dev_extn_t *fdx, virtio_bln_ulong_t target)
{
    KLOCK_QUEUE_HANDLE lh;
    PMDL mdl, head, tail;

    RPRINTK(DPRTL_TRC, ("virtio_bln_free_pages: %d pages\n", target));

    if (target > MAX_PFN_ENTRIES) {
        target = MAX_PFN_ENTRIES;
    }

    KeAcquireInStackQueuedSpinLock(&fdx->balloon_lock, &lh);

    head = NULL;
    tail = NULL;
    for (fdx->num_pfns = 0; fdx->num_pfns < target; fdx->num_pfns++) {
        mdl = balloon_remove_mdl_from_list(fdx);
        if (mdl) {
            fdx->pfn_list[fdx->num_pfns] =
                (virtio_bln_pfn_t)((MmGetMdlPfnArray(mdl)[0]));
            fdx->num_pages--;
            if (head == NULL) {
                head = mdl;
            } else {
                tail->Next = mdl;
            }
            tail = mdl;
        } else {
            break;
        }
    }

    KeReleaseInStackQueuedSpinLock(&lh);

    if (fdx->num_pfns) {
        if (fdx->tell_host_first) {
            virtio_bln_tell_host(fdx, fdx->deflate_q, &fdx->deflate_event);
            virtio_bln_free_mdl_list(head);
        } else {
            virtio_bln_free_mdl_list(head);
            virtio_bln_tell_host(fdx, fdx->deflate_q, &fdx->deflate_event);
        }
    }
    return target;
}

static virtio_bln_ulong_t
virtio_bln_alloc_pages(vbln_dev_extn_t *fdx, virtio_bln_ulong_t target)
{
    PHYSICAL_ADDRESS low, high, skip;
    KLOCK_QUEUE_HANDLE lh;
    PMDL mdl, mdl_list;
    virtio_bln_ulong_t i;
    virtio_bln_pfn_t pfn;


    RPRINTK(DPRTL_TRC, ("virtio_bln_alloc_pages: %d pages\n", target));

    if (target > MAX_PFN_ENTRIES) {
        target = MAX_PFN_ENTRIES;
    }

    low.QuadPart = 0;
    high.QuadPart = 0xffffffffffffffff;
    skip.QuadPart = 0;

    mdl_list = NULL;
    for (i = 0; i < target; i++) {
        /* Leave Windows enough memory to keep running. */
        if (fdx->low_mem_event && KeReadStateEvent(fdx->low_mem_event)) {
            break;
        }
        mdl = MmAllocatePagesForMdl(low, high, skip, PAGE_SIZE);
        if (mdl == NULL) {
            break;
        }
        mdl->Next = mdl_list;
        mdl_list = mdl;
    }

    KeAcquireInStackQueuedSpinLock(&fdx->balloon_lock, &lh);

    for (fdx->num_pfns = 0; mdl_list; fdx->num_pfns++) {
        mdl = mdl_list;
        mdl_list = mdl_list->Next;
        pfn = (virtio_bln_pfn_t)((MmGetMdlPfnArray(mdl)[0]));
        balloon_add_mdl_to_list(fdx, mdl, pfn);
        fdx->pfn_list[fdx->num_pfns] = pfn;
        fdx->num_pages++;
    }

    KeReleaseInStackQueuedSpinLock(&lh);

    if (fdx->num_pfns) {
        virtio_bln_tell_host(fdx, fdx->inflate_q, &fdx->inflate_event);
    }
    return fdx->num_pfns;
}

static void
virtio_bln_set_pages(vbln_dev_extn_t *fdx, uint32_t num)
{
    VIRTIO_DEVICE_SET_CONFIG(&fdx->vdev,
                             FIELD_OFFSET(virtio_bln_config_t, actual),
                             &num,
                             sizeof(num));
}

static int32_t
virtio_bln_get_pages(vbln_dev_extn_t *fdx)
{
    uint32_t pages;

    VIRTIO_DEVICE_GET_CONFIG(&fdx->vdev,
                             FIELD_OFFSET(virtio_bln_config_t, num_pages),
                             &pages,
                             sizeof(pages));
    return (int32_t)(pages - fdx->num_pages);
}

static void
virtio_bln_balloon_pages(vbln_dev_extn_t *fdx)
{
    int32_t target_pages;
    virtio_bln_ulong_t actual_pages;

    do {
        /*
         *Since this is on a work item, DPCs and higer will preempt
         * so no need to yield.
         */
        actual_pages = 0;
        target_pages = virtio_bln_get_pages(fdx);
        if (target_pages > 0) {
            RPRINTK(DPRTL_ON, ("virtio_bln_balloon_pages: alloc %d.\n",
                               target_pages));
            actual_pages = virtio_bln_alloc_pages(fdx, target_pages);
            if (actual_pages < (virtio_bln_ulong_t)target_pages
                    && actual_pages < MAX_PFN_ENTRIES) {
                /* Retrying would take every page Windows manages to free. */
                PRINTK(("%s: low memory, balloon stopped at %d pages.\n",
                        VDEV_DRIVER_NAME, fdx->num_pages));
                target_pages = (int32_t)actual_pages;
            }
        } else if (target_pages < 0) {
            RPRINTK(DPRTL_ON, ("virtio_bln_balloon_pages: free %d.\n",
                               target_pages));
            target_pages = -target_pages;
            actual_pages = virtio_bln_free_pages(fdx, target_pages);
        }

        RPRINTK(DPRTL_ON, ("virtio_bln_balloon_pages: target %d, actual %d.\n",
                           target_pages, actual_pages));

        virtio_bln_set_pages(fdx, fdx->num_pages);
    } while ((virtio_bln_ulong_t)target_pages != actual_pages);
    RPRINTK(DPRTL_DPC, ("virtio_bln_balloon_pages: out.\n"));
}

/* Let the DPC start the worker, so that there is never more than one. */
void
virtio_bln_schedule_worker(vbln_dev_extn_t *fdx)
{
    fdx->config_changed = TRUE;
    KeInsertQueueDpc(&fdx->dpc, NULL, NULL);
}

void
virtio_bln_update_stats(vbln_dev_extn_t *fdx)
{
    virtio_buffer_descriptor_t sg;
    LARGE_INTEGER phys_addr;

    phys_addr = MmGetPhysicalAddress(fdx->stats);
    sg.phys_addr = phys_addr.QuadPart;
    sg.len =  sizeof(virtio_bln_stat_t) * VIRTIO_BALLOON_S_NR;
    vq_add_buf(fdx->stat_q, &sg, 1, 0, fdx);
    vq_kick(fdx->stat_q);
    fdx->has_new_mem_stats = FALSE;
    fdx->backend_wants_mem_stats = FALSE;
}

void
virtio_bln_worker(PDEVICE_OBJECT fdo, PVOID context)
{
    UNREFERENCED_PARAMETER(fdo);

    virtio_bln_work_item_t *vwork_item;
    vbln_dev_extn_t *fdx;
    KLOCK_QUEUE_HANDLE lh;
    BOOLEAN again;

    RPRINTK(DPRTL_ON, ("virtio_bln_worker: in.\n"));

    if (context == NULL) {
        return;
    }
    vwork_item = (virtio_bln_work_item_t *)context;
    fdx = vwork_item->fdx;

    /* The target may change again while the last pages are being handled. */
    do {
        fdx->config_changed = FALSE;
        virtio_bln_balloon_pages(fdx);
        KeAcquireInStackQueuedSpinLock(&fdx->balloon_lock, &lh);
        again = fdx->config_changed && fdx->pnpstate == Started;
        if (!again) {
            fdx->worker_running = FALSE;
        }
        KeReleaseInStackQueuedSpinLock(&lh);
    } while (again);

    IoFreeWorkItem(vwork_item->work_item);
    ExFreePoolWithTag(vwork_item, VIRTIO_BLN_POOL_TAG);
    RPRINTK(DPRTL_ON, ("virtio_bln_worker: out.\n"));
}


void
virtio_bln_dpc(PKDPC dpc, void *context, void *s1, void *s2)
{
    UNREFERENCED_PARAMETER(dpc);
    UNREFERENCED_PARAMETER(s1);
    UNREFERENCED_PARAMETER(s2);

    vbln_dev_extn_t *fdx;
    KLOCK_QUEUE_HANDLE lh;
    virtio_bln_work_item_t *vwork_item;
    unsigned int len;

    if (context == NULL) {
        return;
    }
    fdx = (vbln_dev_extn_t *)context;
    RPRINTK(DPRTL_DPC, ("virtio_bln_dpc: in, power %x, pnp %x.\n",
        fdx->power_state, fdx->pnpstate));

    KeAcquireInStackQueuedSpinLock(&fdx->balloon_lock, &lh);
    /*
     * The balloon is emptied while the device is being removed, so the answers
     * of the host have to be seen in every pnp state.
     */
    if (fdx->inflate_q && fdx->power_state == PowerSystemWorking) {
        RPRINTK(DPRTL_DPC, ("virtio_bln_dpc: inflate_q.\n"));
        if (vq_get_buf(fdx->inflate_q, &len) != NULL) {
            RPRINTK(DPRTL_ON, ("virtio_bln_dpc: set event inflate_q.\n"));
            KeSetEvent (&fdx->inflate_event, IO_NO_INCREMENT, FALSE);
        }
    }
    if (fdx->deflate_q && fdx->power_state == PowerSystemWorking) {
        RPRINTK(DPRTL_DPC, ("virtio_bln_dpc: deflate_q.\n"));
        if (vq_get_buf(fdx->deflate_q, &len) != NULL) {
            RPRINTK(DPRTL_ON, ("virtio_bln_dpc: set event deflate_q.\n"));
            KeSetEvent (&fdx->deflate_event, IO_NO_INCREMENT, FALSE);
        }
    }
    if (fdx->report_q && fdx->power_state == PowerSystemWorking) {
        if (vq_get_buf(fdx->report_q, &len) != NULL) {
            KeSetEvent(&fdx->report_event, IO_NO_INCREMENT, FALSE);
        }
    }
    if (!(vbnctrl_flags & PVCTRL_DISABLE_MEM_STATS) && fdx->stat_q
            && fdx->pnpstate == Started) {
        RPRINTK(DPRTL_DPC, ("virtio_bln_dpc: stat_q.\n"));
        if (vq_get_buf(fdx->stat_q, &len) != NULL) {
            RPRINTK(DPRTL_ON, ("virtio_bln_dpc: backend wants mem stats.\n"));
            fdx->backend_wants_mem_stats = TRUE;
            if (fdx->has_new_mem_stats) {
                RPRINTK(DPRTL_ON, ("virtio_bln_dpc: update stats.\n"));
                virtio_bln_update_stats(fdx);
            }
        }
    }
    if (fdx->pnpstate != Started || fdx->power_state != PowerSystemWorking) {
        RPRINTK(DPRTL_DPC, ("virtio_bln_dpc: out, pnp state %x.\n",
            fdx->pnpstate));
        KeReleaseInStackQueuedSpinLock(&lh);
        return;
    }
    if (!fdx->config_changed || fdx->worker_running) {
        RPRINTK(DPRTL_DPC,
                ("virtio_bln_dpc: out, config changed %d worker running %d\n",
                 fdx->config_changed, fdx->worker_running));
        KeReleaseInStackQueuedSpinLock(&lh);
        return;
    }

    vwork_item = EX_ALLOC_POOL(VPOOL_NON_PAGED,
                               sizeof(virtio_bln_work_item_t),
                               VIRTIO_BLN_POOL_TAG);

    if (vwork_item) {
        vwork_item->work_item = IoAllocateWorkItem(fdx->Self);
        if (vwork_item->work_item != NULL) {
            vwork_item->fdx = fdx;
            fdx->worker_running = TRUE;
            IoQueueWorkItem(vwork_item->work_item,
                            virtio_bln_worker,
                            DelayedWorkQueue,
                            vwork_item);
            RPRINTK(DPRTL_DPC, ("virtio_bln_dpc: IoQueueWorkItem\n"));
        } else {
            PRINTK(("virtio_bln_dpc: IoAllocateWorkItem failed.\n"));
            ExFreePoolWithTag(vwork_item, VIRTIO_BLN_POOL_TAG);
        }
    }
    KeReleaseInStackQueuedSpinLock(&lh);

    RPRINTK(DPRTL_DPC, ("virtio_bln_dpc: out.\n"));
}

BOOLEAN
wdm_device_interrupt_message_service(
    PKINTERRUPT Interrupt,
    PVOID context,
    ULONG  MessageId)
{
    UNREFERENCED_PARAMETER(MessageId);

    return wdm_device_isr(Interrupt, context);
}

BOOLEAN
wdm_device_isr(IN PKINTERRUPT InterruptObject, IN PVOID context)
{
    UNREFERENCED_PARAMETER(InterruptObject);
    UNREFERENCED_PARAMETER(context);

    vbln_dev_extn_t *fdx;
    BOOLEAN int_serviced;
    ULONG isr_status;

    DPRINTK(DPRTL_INT, ("%s %s: (irql %d) in\n",
                        VDEV_DRIVER_NAME, __func__, KeGetCurrentIrql()));

    if (context == NULL) {
        return FALSE;
    }
    fdx = (vbln_dev_extn_t *)context;
    isr_status = virtio_device_read_isr_status(&fdx->vdev);
    if (isr_status > 0) {
        int_serviced = TRUE;
        if (isr_status & VIRTIO_PCI_ISR_CONFIG) {
            fdx->config_changed = TRUE;
        }
        KeInsertQueueDpc(&fdx->dpc, NULL, NULL);
    } else {
        int_serviced = FALSE;
    }

    DPRINTK(DPRTL_INT, ("%s %s: serviced interrupt = %d, out\n",
                        VDEV_DRIVER_NAME, __func__, int_serviced));
    return int_serviced;
}

static void
virtio_bln_dev_reset(vbln_dev_extn_t *fdx)
{
    uint8_t status;

    VIRTIO_DEVICE_RESET(&fdx->vdev);
    virtio_device_reset_features(&fdx->vdev);
    status = VIRTIO_DEVICE_GET_STATUS(&fdx->vdev);
    if (status) {
        RPRINTK(DPRTL_ON,
            ("%s Device status is still %02X\n", __func__, (ULONG)status));
        VIRTIO_DEVICE_RESET(&fdx->vdev);
        status = VIRTIO_DEVICE_GET_STATUS(&fdx->vdev);
        RPRINTK(DPRTL_ON,
            ("%s Device status on retry %02X\n", __func__, (ULONG)status));
    }
    virtio_device_add_status(&fdx->vdev, VIRTIO_CONFIG_S_ACKNOWLEDGE);
    virtio_device_add_status(&fdx->vdev, VIRTIO_CONFIG_S_DRIVER);
}

static void
virtio_bln_disable_interrupts(vbln_dev_extn_t *fdx)
{
    /* The queues are missing when the device failed to start or to wake up. */
    if (fdx->deflate_q) {
        vq_stop_interrupts(fdx->deflate_q);
    }
    if (fdx->inflate_q) {
        vq_stop_interrupts(fdx->inflate_q);
    }
    if (fdx->stat_q) {
        vq_stop_interrupts(fdx->stat_q);
    }
    if (fdx->report_q) {
        vq_stop_interrupts(fdx->report_q);
    }
}

static void
virtio_bln_enable_interrupts(vbln_dev_extn_t *fdx)
{
    vq_start_interrupts(fdx->deflate_q);
    vq_start_interrupts(fdx->inflate_q);
    vq_start_interrupts(fdx->stat_q);
    if (fdx->report_q) {
        vq_start_interrupts(fdx->report_q);
    }
}

static void
virtio_bln_delete_qs(vbln_dev_extn_t *fdx)
{
    if (fdx->deflate_q)  {
        VIRTIO_DEVICE_QUEUE_DELETE(&fdx->vdev, fdx->deflate_q, TRUE);
        fdx->deflate_q = NULL;
    }
    if (fdx->inflate_q)  {
        VIRTIO_DEVICE_QUEUE_DELETE(&fdx->vdev, fdx->inflate_q, TRUE);
        fdx->inflate_q = NULL;
    }
    if (fdx->report_q)  {
        VIRTIO_DEVICE_QUEUE_DELETE(&fdx->vdev, fdx->report_q, TRUE);
        fdx->report_q = NULL;
    }
    if (fdx->stat_q)  {
        VIRTIO_DEVICE_QUEUE_DELETE(&fdx->vdev, fdx->stat_q, TRUE);
        fdx->stat_q = NULL;
        if (fdx->stats) {
            ExFreePoolWithTag(fdx->stats, VIRTIO_BLN_POOL_TAG);
            fdx->stats = NULL;
        }
    }
}

/*
 * Borrow the free 2 MB chunks found between low and high, tell the host that it
 * can take their memory back, then return them to Windows.
 * Returns FALSE when reporting has to end.
 */
static BOOLEAN
virtio_bln_report_window(vbln_dev_extn_t *fdx, PHYSICAL_ADDRESS low,
                         PHYSICAL_ADDRESS high, ULONG *reported)
{
    virtio_buffer_descriptor_t sg[REPORT_MAX_CHUNKS];
    KLOCK_QUEUE_HANDLE lh;
    PHYSICAL_ADDRESS skip;
    PVOID waits[2];
    PPFN_NUMBER pfn;
    PMDL mdl;
    ULONG chunks;
    ULONG i;

    skip.QuadPart = REPORT_CHUNK_SIZE;
    mdl = MmAllocatePagesForMdlEx(low, high, skip, REPORT_WINDOW_SIZE, MmCached,
                                  MM_DONT_ZERO_ALLOCATION
                                      | MM_ALLOCATE_REQUIRE_CONTIGUOUS_CHUNKS);
    if (mdl == NULL) {
        return TRUE;
    }

    chunks = MmGetMdlByteCount(mdl) / REPORT_CHUNK_SIZE;
    if (chunks == 0) {
        MmFreePagesFromMdl(mdl);
        ExFreePool(mdl);
        return TRUE;
    }

    pfn = MmGetMdlPfnArray(mdl);
    for (i = 0; i < chunks; i++) {
        sg[i].phys_addr = (uint64_t)pfn[i * REPORT_CHUNK_PAGES] << PAGE_SHIFT;
        sg[i].len = REPORT_CHUNK_SIZE;
    }

    KeClearEvent(&fdx->report_event);
    KeAcquireInStackQueuedSpinLock(&fdx->balloon_lock, &lh);
    vq_add_buf(fdx->report_q, sg, 0, chunks, fdx);
    vq_kick(fdx->report_q);
    KeReleaseInStackQueuedSpinLock(&lh);

    waits[0] = &fdx->report_event;
    waits[1] = &fdx->report_stop_event;
    if (KeWaitForMultipleObjects(2, waits, WaitAny, Executive, KernelMode,
                                 FALSE, NULL, NULL) != STATUS_WAIT_0) {
        /* The host may still use the pages, suspend frees them after reset. */
        fdx->report_mdl = mdl;
        return FALSE;
    }

    /*
     * Never touch the pages here, nor give them back with MmFreePagesFromMdlEx
     * and MM_FREE_MDL_PAGES_ZERO: it clears them, so the host has to provide
     * the memory again.
     */
    MmFreePagesFromMdl(mdl);
    ExFreePool(mdl);
    *reported += chunks;
    return TRUE;
}

static KSTART_ROUTINE virtio_bln_report_thread;

static void
virtio_bln_report_thread(PVOID context)
{
    vbln_dev_extn_t *fdx = (vbln_dev_extn_t *)context;
    PPHYSICAL_MEMORY_RANGE ranges;
    PHYSICAL_ADDRESS low, high, end;
    LARGE_INTEGER interval;
    ULONG reported;
    ULONG i;
    BOOLEAN more = TRUE;

    KeSetPriorityThread(KeGetCurrentThread(), LOW_PRIORITY + 1);
    interval.QuadPart = Int32x32To64(REPORT_INTERVAL_SEC, -10000000);

    while (more && KeWaitForSingleObject(&fdx->report_stop_event, Executive,
                                         KernelMode, FALSE, &interval)
                       == STATUS_TIMEOUT) {
        ranges = MmGetPhysicalMemoryRanges();
        if (ranges == NULL) {
            continue;
        }
        reported = 0;
        for (i = 0; more && ranges[i].NumberOfBytes.QuadPart; i++) {
            low = ranges[i].BaseAddress;
            end.QuadPart = low.QuadPart + ranges[i].NumberOfBytes.QuadPart;
            while (more && low.QuadPart < end.QuadPart) {
                if ((fdx->low_mem_event && KeReadStateEvent(fdx->low_mem_event))
                        || KeReadStateEvent(&fdx->report_stop_event)) {
                    break;
                }
                high.QuadPart = (low.QuadPart & ~((LONGLONG)REPORT_WINDOW_SIZE
                    - 1)) + REPORT_WINDOW_SIZE;
                if (high.QuadPart > end.QuadPart) {
                    high = end;
                }
                high.QuadPart--;
                more = virtio_bln_report_window(fdx, low, high, &reported);
                low.QuadPart = high.QuadPart + 1;
            }
        }
        ExFreePool(ranges);
        PRINTK(("%s: reported %d MB of free memory.\n",
                VDEV_DRIVER_NAME, reported * 2));
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static void
virtio_bln_start_report(vbln_dev_extn_t *fdx)
{
    HANDLE handle;

    KeInitializeEvent(&fdx->report_event, SynchronizationEvent, FALSE);
    KeInitializeEvent(&fdx->report_stop_event, NotificationEvent, FALSE);
    if (NT_SUCCESS(PsCreateSystemThread(&handle, THREAD_ALL_ACCESS, NULL, NULL,
                                        NULL, virtio_bln_report_thread, fdx))) {
        ObReferenceObjectByHandle(handle, THREAD_ALL_ACCESS, NULL, KernelMode,
                                  (PVOID *)&fdx->report_thread, NULL);
        ZwClose(handle);
    }
}

NTSTATUS
wdm_device_virtio_init(PFDO_DEVICE_EXTENSION fdx)
{
    uint64_t host_features;
    uint64_t guest_features;
    NTSTATUS status = STATUS_SUCCESS;

    RPRINTK(DPRTL_ON, ("%s %s: in\n", VDEV_DRIVER_NAME, __func__));
    do {
        virtio_bln_dev_reset(fdx);

        guest_features = 0;
        host_features = VIRTIO_DEVICE_GET_FEATURES(&fdx->vdev);
        PRINTK(("%s: host features 0x%llx\n", VDEV_DRIVER_NAME, host_features));
        if (virtio_is_feature_enabled(host_features, VIRTIO_F_VERSION_1)) {
            virtio_feature_enable(guest_features, VIRTIO_F_VERSION_1);
        }
        if (virtio_is_feature_enabled(host_features,
                                      VIRTIO_BALLOON_F_STATS_VQ)) {
            RPRINTK(DPRTL_ON, ("%s %s: enable stats feature\n",
                               VDEV_DRIVER_NAME, __func__));
            virtio_feature_enable(guest_features, VIRTIO_BALLOON_F_STATS_VQ);
        }
        if ((vbnctrl_flags & PVCTRL_FREE_PAGE_REPORT)
                && virtio_is_feature_enabled(host_features,
                                             VIRTIO_BALLOON_F_STATS_VQ)
                && virtio_is_feature_enabled(host_features,
                                             VIRTIO_BALLOON_F_REPORTING)) {
            virtio_feature_enable(guest_features, VIRTIO_BALLOON_F_REPORTING);
        }
        PRINTK(("%s: setting guest features 0x%llx\n",
                VDEV_DRIVER_NAME, guest_features));
        fdx->guest_features = guest_features;
        virtio_device_set_guest_feature_list(&fdx->vdev, guest_features);

        fdx->inflate_q = VIRTIO_DEVICE_QUEUE_SETUP(&fdx->vdev,
                                       VIRTIO_QUEUE_BALLOON_INFLATE,
                                       NULL,
                                       NULL,
                                       0,
                                       VIRTIO_MSI_NO_VECTOR);
        if (fdx->inflate_q == NULL) {
            PRINTK(("%s %s: balloon failed to setup inflate q.\n",
                    VDEV_DRIVER_NAME, __func__));
            status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }

        fdx->deflate_q = VIRTIO_DEVICE_QUEUE_SETUP(&fdx->vdev,
                                       VIRTIO_QUEUE_BALLOON_DEFLATE,
                                       NULL,
                                       NULL,
                                       0,
                                       VIRTIO_MSI_NO_VECTOR);
        if (fdx->deflate_q == NULL) {
            PRINTK(("%s %s: balloon failed to setup deflate q.\n",
                    VDEV_DRIVER_NAME, __func__));
            status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }

        if (virtio_is_feature_enabled(host_features,
                                      VIRTIO_BALLOON_F_STATS_VQ)) {
            PRINTK(("%s %s: balloon has stats queue.\n",
                    VDEV_DRIVER_NAME, __func__));
            fdx->stat_q = VIRTIO_DEVICE_QUEUE_SETUP(&fdx->vdev,
                                           VIRTIO_QUEUE_BALLOON_STAT,
                                           NULL,
                                           NULL,
                                           0,
                                           VIRTIO_MSI_NO_VECTOR);
            if (fdx->stat_q == NULL) {
                PRINTK(("%s %s: balloon failed to setup stat q.\n",
                        VDEV_DRIVER_NAME, __func__));
                status = STATUS_INSUFFICIENT_RESOURCES;
                break;
            }
            fdx->stats = EX_ALLOC_POOL(VPOOL_NON_PAGED,
                                       sizeof(virtio_bln_stat_t)
                                            * VIRTIO_BALLOON_S_NR,
                                       VIRTIO_BLN_POOL_TAG);
            if (fdx->stats == NULL) {
                PRINTK(("%s %s: balloon failed to alloc stat pool.\n",
                        VDEV_DRIVER_NAME, __func__));
                status = STATUS_INSUFFICIENT_RESOURCES;
                break;
            }
            RtlFillMemory(fdx->stats,
                sizeof(virtio_bln_stat_t) * VIRTIO_BALLOON_S_NR,
                -1);
            virtio_bln_update_stats(fdx);
        }

        if (virtio_is_feature_enabled(guest_features,
                                      VIRTIO_BALLOON_F_REPORTING)) {
            /* The host numbers its queues without leaving holes. */
            fdx->report_q = VIRTIO_DEVICE_QUEUE_SETUP(&fdx->vdev,
                (uint16_t)(VIRTIO_QUEUE_BALLOON_STAT + 1
                    + (virtio_is_feature_enabled(host_features,
                        VIRTIO_BALLOON_F_FREE_PAGE_HINT) ? 1 : 0)),
                NULL,
                NULL,
                0,
                VIRTIO_MSI_NO_VECTOR);
            PRINTK(("%s %s: free page reporting queue %p.\n",
                    VDEV_DRIVER_NAME, __func__, fdx->report_q));
        }

        fdx->pfn_list = EX_ALLOC_POOL(VPOOL_NON_PAGED,
                                      PAGE_SIZE,
                                      VIRTIO_BLN_POOL_TAG);
        if (fdx->pfn_list == NULL) {
            PRINTK(("%s %s: balloon failed to alloc pfn list.\n",
                    VDEV_DRIVER_NAME, __func__));
            status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }

        fdx->tell_host_first = virtio_device_has_host_feature(&fdx->vdev,
            VIRTIO_BALLOON_F_MUST_TELL_HOST);
        mb();

        fdx->low_mem_pages   = 0;
        fdx->high_mem_pages  = 0;

    } while (FALSE);

    if (NT_SUCCESS(status)) {
        virtio_device_add_status(&fdx->vdev, VIRTIO_CONFIG_S_DRIVER_OK);
        PRINTK(("%s %s: balloon initial pages to be ballooned = %d.\n",
                VDEV_DRIVER_NAME, __func__, virtio_bln_get_pages(fdx)));

        virtio_bln_enable_interrupts(fdx);
        if (fdx->report_q) {
            virtio_bln_start_report(fdx);
        }
    } else {
        PRINTK(("%s %s: balloon init failed, %x\n",
                VDEV_DRIVER_NAME, __func__, status));
        virtio_device_add_status(&fdx->vdev, VIRTIO_CONFIG_S_FAILED);
        virtio_bln_destroy(fdx);
    }

    RPRINTK(DPRTL_ON, ("%s %s: out.\n", VDEV_DRIVER_NAME, __func__));
    return status;
}

void
virtio_bln_suspend(vbln_dev_extn_t *fdx)
{
    LARGE_INTEGER timeout;
    KLOCK_QUEUE_HANDLE lh;
    BOOLEAN claimed;

    PRINTK(("%s %s: pages to be returned %d\n",
            VDEV_DRIVER_NAME, __func__, fdx->num_pages));

    timeout.QuadPart = -10000000; /* 1 second */
    /* Take the place of the worker, so that no new one can start. */
    for (;;) {
        KeAcquireInStackQueuedSpinLock(&fdx->balloon_lock, &lh);
        claimed = !fdx->worker_running;
        fdx->worker_running = TRUE;
        KeReleaseInStackQueuedSpinLock(&lh);
        if (claimed) {
            break;
        }
        PRINTK(("%s %s: waiting for worker to finish.\n",
                VDEV_DRIVER_NAME, __func__));
        KeDelayExecutionThread(KernelMode, FALSE, &timeout);
    }

    if (fdx->report_thread) {
        KeSetEvent(&fdx->report_stop_event, IO_NO_INCREMENT, FALSE);
        KeWaitForSingleObject(fdx->report_thread, Executive, KernelMode, FALSE,
                              NULL);
        ObDereferenceObject(fdx->report_thread);
        fdx->report_thread = NULL;
    }

    while (fdx->num_pages) {
        RPRINTK(DPRTL_ON, (
            "%s %s: free, pages to be returned %d, freed %d.\n",
            VDEV_DRIVER_NAME, __func__,
            fdx->num_pages, virtio_bln_get_pages(fdx)));
        virtio_bln_free_pages(fdx, fdx->num_pages);
    }

    virtio_bln_set_pages(fdx, fdx->num_pages);
    virtio_bln_disable_interrupts(fdx);

    /* Keep the DPC from functioning after interrupts are disabled. */
    KeAcquireInStackQueuedSpinLock(&fdx->balloon_lock, &lh);
    fdx->power_state = PowerSystemSleeping3;
    fdx->worker_running = FALSE;
    KeReleaseInStackQueuedSpinLock(&lh);

    virtio_device_remove_status(&fdx->vdev, VIRTIO_CONFIG_S_DRIVER_OK);

    virtio_bln_delete_qs(fdx);

    VIRTIO_DEVICE_RESET(&fdx->vdev);
    virtio_device_reset_features(&fdx->vdev);

    if (fdx->report_mdl) {
        MmFreePagesFromMdl(fdx->report_mdl);
        ExFreePool(fdx->report_mdl);
        fdx->report_mdl = NULL;
    }

    RPRINTK(DPRTL_ON, ("%s %s: irql %d, port status %x\n",
            VDEV_DRIVER_NAME, __func__,
            KeGetCurrentIrql(), VIRTIO_DEVICE_GET_STATUS(&fdx->vdev)));

    if (fdx->pfn_list) {
        ExFreePoolWithTag(fdx->pfn_list, VIRTIO_BLN_POOL_TAG);
        fdx->pfn_list = NULL;
        RPRINTK(DPRTL_ON, ("%s %s: fdx->pfn_list = NUL\n",
                           VDEV_DRIVER_NAME, __func__));
    }

    PRINTK(("%s %s: pages to be returned %d, freed %d.\n",
            VDEV_DRIVER_NAME, __func__,
            fdx->num_pages, virtio_bln_get_pages(fdx)));
}

void
virtio_bln_destroy(vbln_dev_extn_t *fdx)
{
    RPRINTK(DPRTL_ON, ("%s %s: in\n", VDEV_DRIVER_NAME, __func__));
    if (fdx && fdx->sig == VIRTIO_BLN_SIG) {
        virtio_bln_suspend(fdx);

        if (DriverInterruptObj) {
            RPRINTK(DPRTL_ON, ("%s %s: IoDisconnectInterrupt\n",
                               VDEV_DRIVER_NAME, __func__));
            IoDisconnectInterrupt(DriverInterruptObj);
            DriverInterruptObj = NULL;
        }
        KeFlushQueuedDpcs();

        wdm_unmap_io_space(fdx);
        fdx->sig = 0;
    }
    RPRINTK(DPRTL_ON, ("%s %s: out.\n", VDEV_DRIVER_NAME,  __func__));
}
