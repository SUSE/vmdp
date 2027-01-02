/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright 2014-2026 SUSE LLC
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

#include "pvvxsvc.h"
#include <stdio.h>
#include <Pdh.h>
#include <PdhMsg.h>
#include <Psapi.h>

static PDH_HQUERY g_query;

static struct {
    LPCWSTR path;
    uint16_t tag;
    BOOL pages;
    PDH_HCOUNTER counter;
} g_counters[] = {
    {L"\\Memory\\Pages Input/sec", VIRTIO_BALLOON_S_SWAP_IN, TRUE, NULL},
    {L"\\Memory\\Pages Output/sec", VIRTIO_BALLOON_S_SWAP_OUT, TRUE, NULL},
    {L"\\Memory\\Page Reads/sec", VIRTIO_BALLOON_S_MAJFLT, FALSE, NULL},
    {L"\\Memory\\Page Faults/sec", VIRTIO_BALLOON_S_MINFLT, FALSE, NULL},
};

void co_cleanup(void)
{
    uint16_t i;

    PdhCloseQuery(g_query);
    g_query = NULL;
    for (i = 0; i < ARRAYSIZE(g_counters); i++) {
        g_counters[i].counter = NULL;
    }
}

/* WMI returns the same counters but keeps its host process busy. */
BOOL co_init(void)
{
    return PdhOpenQuery(NULL, 0, &g_query) == ERROR_SUCCESS;
}

static void
mem_set_stat(virtio_bln_stat_t *mstat, uint16_t tag, uint64_t val)
{
    mstat[tag].tag = tag;
    mstat[tag].val = val;
}

BOOL
mem_update(virtio_bln_stat_t *mstat)
{
    PERFORMANCE_INFORMATION pi = {sizeof(pi)};
    PDH_RAW_COUNTER raw;
    uint16_t i;

    for (i = 0; i < VIRTIO_BALLOON_S_NR; i++) {
        mem_set_stat(mstat, i, (uint64_t)-1);
    }

    if (GetPerformanceInfo(&pi, sizeof(pi))) {
        /*
         * Available memory includes the standby cache, which Windows gives
         * back on demand.  Hosts compute the memory in use as total - free.
         */
        mem_set_stat(mstat, VIRTIO_BALLOON_S_MEMFREE,
            (uint64_t)pi.PhysicalAvailable * pi.PageSize);
        mem_set_stat(mstat, VIRTIO_BALLOON_S_AVAIL,
            (uint64_t)pi.PhysicalAvailable * pi.PageSize);
        mem_set_stat(mstat, VIRTIO_BALLOON_S_MEMTOT,
            (uint64_t)pi.PhysicalTotal * pi.PageSize);
        mem_set_stat(mstat, VIRTIO_BALLOON_S_CACHES,
            (uint64_t)pi.SystemCache * pi.PageSize);
    }

    /*
     * Windows may lack these counters, at boot or when its registry of
     * counters is damaged: report the rest, and try again next time.
     */
    for (i = 0; i < ARRAYSIZE(g_counters); i++) {
        if (g_counters[i].counter == NULL
                && PdhAddEnglishCounter(g_query, g_counters[i].path, 0,
                                        &g_counters[i].counter)
                    != ERROR_SUCCESS) {
            g_counters[i].counter = NULL;
        }
    }
    PdhCollectQueryData(g_query);

    /* The raw value is a running total, which is what the host expects. */
    for (i = 0; i < ARRAYSIZE(g_counters); i++) {
        if (g_counters[i].counter != NULL
                && PdhGetRawCounterValue(g_counters[i].counter, NULL, &raw)
                    == ERROR_SUCCESS
                && (raw.CStatus == PDH_CSTATUS_VALID_DATA
                    || raw.CStatus == PDH_CSTATUS_NEW_DATA)) {
            mem_set_stat(mstat, g_counters[i].tag, (uint64_t)raw.FirstValue
                * (g_counters[i].pages ? pi.PageSize : 1));
        }
    }
    return TRUE;
}
