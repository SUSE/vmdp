/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright 2006-2012 Novell, Inc.
 * Copyright 2012-2026 SUSE LLC
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "miniport.h"

NDIS_HANDLE MiniportDriverContext;

SET_OPTIONS MPSetOptions;
MINIPORT_PAUSE MPPause;
MINIPORT_RESTART MPRestart;

NDIS_STATUS
DriverEntry6(PVOID DriverObject, PVOID RegistryPath)
{
    NDIS_STATUS status;
    NDIS_MINIPORT_DRIVER_CHARACTERISTICS mp_char;
    UCHAR major_ver;
    UCHAR minor_ver;

    RPRINTK(DPRTL_ON, ("VNIF: DriverEntry6 - IN.\n"));

    vnif_get_runtime_ndis_ver(&major_ver, &minor_ver);

    NdisZeroMemory(&mp_char, sizeof(mp_char));

    mp_char.Header.Type = NDIS_OBJECT_TYPE_MINIPORT_DRIVER_CHARACTERISTICS;

#if NDIS_SUPPORT_NDIS61
    mp_char.Header.Size =
        NDIS_SIZEOF_MINIPORT_DRIVER_CHARACTERISTICS_REVISION_2;
    mp_char.Header.Revision =
        NDIS_MINIPORT_DRIVER_CHARACTERISTICS_REVISION_2;
#else
    mp_char.Header.Size =
        NDIS_SIZEOF_MINIPORT_DRIVER_CHARACTERISTICS_REVISION_1;
    mp_char.Header.Revision =
        NDIS_MINIPORT_DRIVER_CHARACTERISTICS_REVISION_1;
#endif
#if NDIS_SUPPORT_NDIS680
    if (minor_ver >= 80) {
        mp_char.Header.Size =
            NDIS_SIZEOF_MINIPORT_DRIVER_CHARACTERISTICS_REVISION_3;
        mp_char.Header.Revision =
            NDIS_MINIPORT_DRIVER_CHARACTERISTICS_REVISION_3;
    }
#endif

    mp_char.MajorNdisVersion    = major_ver;
    mp_char.MinorNdisVersion    = minor_ver;

    mp_char.MajorDriverVersion  = VNIF_MAJOR_DRIVER_VERSION;
    mp_char.MinorDriverVersion  = VNIF_MINOR_DRIVER_VERSION;

    mp_char.SetOptionsHandler           = MPSetOptions;

    mp_char.InitializeHandlerEx         = MPInitialize;
    mp_char.HaltHandlerEx               = MPHalt;

    mp_char.UnloadHandler               = MPUnload;

    mp_char.PauseHandler                = MPPause;
    mp_char.RestartHandler              = MPRestart;
    mp_char.OidRequestHandler           = MPOidRequest;
    mp_char.SendNetBufferListsHandler   = MPSendNetBufferLists;
    mp_char.ReturnNetBufferListsHandler = MPReturnNetBufferLists;
    mp_char.CancelSendHandler           = MPCancelSends;
    mp_char.DevicePnPEventNotifyHandler = MPPnPEventNotify;
    mp_char.ShutdownHandlerEx           = MPShutdown;
    mp_char.CheckForHangHandlerEx       = MPCheckForHang;
    mp_char.ResetHandlerEx              = MPReset;
    mp_char.CancelOidRequestHandler     = MPCancelOidRequest;

    RPRINTK(DPRTL_INIT, ("Calling NdisMRegisterMiniportDriver...\n"));

    status = NdisMRegisterMiniportDriver(DriverObject, RegistryPath,
        (PNDIS_HANDLE)MiniportDriverContext,
        &mp_char,
        &NdisMiniportDriverHandle);
    RPRINTK(DPRTL_ON, ("VNIF: DriverEntry6 - OUT %x.\n", status));
    return status;
}

NDIS_STATUS
MPSetOptions(IN NDIS_HANDLE ndisMiniportDriverHandle,
    IN NDIS_HANDLE miniportDriverContext)
{
    UNREFERENCED_PARAMETER(ndisMiniportDriverHandle);
    UNREFERENCED_PARAMETER(miniportDriverContext);

    RPRINTK(DPRTL_ON, ("VNIF: MPSetOptions.\n"));
    return NDIS_STATUS_SUCCESS;
}

VOID
MPCancelSends(NDIS_HANDLE MiniportAdapterContext, PVOID CancelId)
{
    PVNIF_ADAPTER adapter = (PVNIF_ADAPTER) MiniportAdapterContext;
    PQUEUE_ENTRY entry, prev_entry, next_entry;
    PNET_BUFFER_LIST nb_list;
    PNET_BUFFER_LIST cancel_head_nb_list = NULL;
    PNET_BUFFER_LIST cancel_tail_nb_list = NULL;
    PVOID nb_list_id;
    UINT i;

    RPRINTK(DPRTL_ON, ("====> MPCancelSendNetBufferLists\n"));

    for (i = 0; i < adapter->num_paths; i++) {
        prev_entry = NULL;

        NdisAcquireSpinLock(&adapter->path[i].tx_path_lock);

        /*
         * Walk through the send wait queue and complete sends
         * with matching Id
         */
        do {
            if (IsQueueEmpty(&adapter->path[i].send_wait_queue)) {
                break;
            }

            entry = GetHeadQueue(&adapter->path[i].send_wait_queue);

            while (entry != NULL) {
                nb_list = VNIF_GET_NET_BUFFER_LIST_FROM_QUEUE_LINK(entry);

                nb_list_id = NDIS_GET_NET_BUFFER_LIST_CANCEL_ID(nb_list);

                if ((nb_list_id == CancelId) &&
                        (nb_list != adapter->path[i].sending_nbl)) {
                    /* This packet has the right CancelId */
                    NET_BUFFER_LIST_STATUS(nb_list) =
                        NDIS_STATUS_REQUEST_ABORTED;
                    adapter->nWaitSend--;
                    next_entry = entry->Next;

                    if (prev_entry == NULL) {
                        adapter->path[i].send_wait_queue.Head = next_entry;
                        if (next_entry == NULL) {
                            adapter->path[i].send_wait_queue.Tail = NULL;
                        }
                    } else {
                        prev_entry->Next = next_entry;
                        if (next_entry == NULL) {
                            adapter->path[i].send_wait_queue.Tail = prev_entry;
                        }
                    }

                    entry = entry->Next;

                    /* Queue this NetBufferList for cancellation */
                    if (cancel_head_nb_list == NULL) {
                        cancel_head_nb_list = nb_list;
                        cancel_tail_nb_list = nb_list;
                    } else {
                        NET_BUFFER_LIST_NEXT_NBL(cancel_tail_nb_list) = nb_list;
                        cancel_tail_nb_list = nb_list;
                    }
                } else {
                    /* This packet doesn't have the right CancelId */
                    prev_entry = entry;
                    entry = entry->Next;
                }
            }
        } while (FALSE);

        NdisReleaseSpinLock(&adapter->path[i].tx_path_lock);

        /* Get the packets from SendCancelQueue and complete them if any */
        if (cancel_head_nb_list != NULL) {
            NET_BUFFER_LIST_NEXT_NBL(cancel_tail_nb_list) = NULL;

            NdisMSendNetBufferListsComplete(
                adapter->AdapterHandle,
                cancel_head_nb_list,
                (ULONG)NDIS_STATUS_SEND_ABORTED);
        }
    }

    RPRINTK(DPRTL_ON, ("<==== MPCancelSendNetBufferLists\n"));
}

NDIS_STATUS
MPPause(IN NDIS_HANDLE MiniportAdapterContext,
    IN PNDIS_MINIPORT_PAUSE_PARAMETERS MiniportPauseParameters)
{
    UNREFERENCED_PARAMETER(MiniportPauseParameters);

    PVNIF_ADAPTER adapter = (PVNIF_ADAPTER) MiniportAdapterContext;

    RPRINTK(DPRTL_ON, ("VNIF: MPPause %s %x - IN\n",
        adapter->node_name, adapter->CurrentAddress[MAC_LAST_DIGIT]));

    VNIF_SET_FLAG(adapter, VNF_ADAPTER_PAUSING);

    VNIFQuiesce(adapter);

    VNIF_SET_FLAG(adapter, VNF_ADAPTER_PAUSED);
    VNIF_CLEAR_FLAG(adapter, VNF_ADAPTER_PAUSING);

    RPRINTK(DPRTL_ON, ("VNIF: MPPause %s %x - OUT\n",
        adapter->node_name, adapter->CurrentAddress[MAC_LAST_DIGIT]));
    return NDIS_STATUS_SUCCESS;
}

NDIS_STATUS
MPRestart(IN NDIS_HANDLE MiniportAdapterContext,
    IN PNDIS_MINIPORT_RESTART_PARAMETERS  MiniportRestartParameters)
{
    UNREFERENCED_PARAMETER(MiniportRestartParameters);

    PVNIF_ADAPTER adapter = (PVNIF_ADAPTER) MiniportAdapterContext;
    KIRQL old_irql;
    UINT i;
    UINT num_rx_to_process;

    RPRINTK(DPRTL_ON, ("VNIF: MPRestart %s %x - IN\n",
        adapter->node_name, adapter->CurrentAddress[MAC_LAST_DIGIT]));

    VNIF_CLEAR_FLAG(adapter, VNF_ADAPTER_PAUSED);

    KeRaiseIrql(DISPATCH_LEVEL, &old_irql);
    for (i = 0; i < adapter->num_paths; i++) {
#if NDIS_SUPPORT_NDIS685
        /*
         * While not ready, a TX interrupt masks the queue without requesting
         * the poll, and the drain leaves queued sends in send_wait_queue.
         * Request the TX poll now, otherwise completions are never reaped
         * and queued sends never leave once nothing is in flight.
         */
        if (adapter->b_use_ndis_poll == TRUE
                && adapter->path[i].tx_poll_context.nph != NULL
                && (VNIF_RING_HAS_UNCONSUMED_RESPONSES(adapter->path[i].tx)
                    || !IsQueueEmpty(&adapter->path[i].send_wait_queue))) {
            NdisRequestPoll(adapter->path[i].tx_poll_context.nph, NULL);
        }
#endif
        num_rx_to_process = VNIF_RING_HAS_UNCONSUMED_RESPONSES(
            adapter->path[i].rx);
        if (num_rx_to_process != 0){
            RPRINTK(DPRTL_ON, ("  Number of RX[%d] to process: %d\n",
                               i,
                               num_rx_to_process));
#if NDIS_SUPPORT_NDIS685
            if (adapter->b_use_ndis_poll == TRUE) {
                NdisRequestPoll(adapter->path[i].rx_poll_context.nph, NULL);
            } else {
#endif
                vnif_txrx_interrupt_dpc(adapter,
                                        VNIF_RX_INT,
                                        i,
                                        NDIS_INDICATE_ALL_NBLS);
#if NDIS_SUPPORT_NDIS685
            }
#endif
        }
    }
    KeLowerIrql(old_irql);

    if (VNIF_TEST_FLAG(adapter, VNF_ADAPTER_NEEDS_RSTART)) {
        vnif_restart_interface(adapter);
        VNIF_CLEAR_FLAG(adapter, VNF_ADAPTER_NEEDS_RSTART);
    }

    RPRINTK(DPRTL_ON, ("VNIF: MPRestart %s %x - OUT\n",
        adapter->node_name, adapter->CurrentAddress[MAC_LAST_DIGIT]));
    return NDIS_STATUS_SUCCESS;
}
