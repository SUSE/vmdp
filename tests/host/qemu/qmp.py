#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright 2026 SUSE LLC
"""qmp.py <command> [args] : talk to the test guest's QMP socket (WORK/qmp.sock, WORK default /var/lib/vmdp-tests).

  health <dev> [<dev>...]   exit 1 if QEMU marked a virtio device broken (VIRTIO_CONFIG_S_NEEDS_RESET), e.g. after
                            the driver made more requests available than the ring holds
  queues <dev>              per-virtqueue indexes (x-query-virtio-queue-status): avail vs used, in-use count
  resize <dev> +<bytes>     grow the disk online (block_resize) and poll the device's ISR register for 10 s.
                            QEMU sets the ISR config bit on a config change; only the guest driver's read in its
                            interrupt handler clears it.  With one shared MSI-X vector (or INTx) a quick clear
                            shows the config interrupt was delivered and handled.  With a dedicated config vector
                            the driver never reads ISR, so there it stays set; check the size in the guest instead.
  size <dev>                current virtual size in bytes
  reset | pause | cont      system_reset / stop / cont
  kill                      SIGKILL the QEMU process (power loss); restart with run-guest.sh start
Uses only the Python standard library.  Device ids are the -device id= values in run-guest.sh.
"""
import json, os, signal, socket, sys, time

WORK = os.environ.get('WORK', '/var/lib/vmdp-tests')


class Qmp:
    def __init__(self):
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(os.path.join(WORK, 'qmp.sock'))
        self.f = self.s.makefile('rw')
        self.f.readline()
        self.cmd('qmp_capabilities')

    def cmd(self, name, **args):
        self.f.write(json.dumps({'execute': name, 'arguments': args} if args else {'execute': name}) + '\n')
        self.f.flush()
        while True:
            r = json.loads(self.f.readline())
            if 'return' in r:
                return r['return']
            if 'error' in r:
                raise RuntimeError(f"{name}: {r['error'].get('desc')}")


def vpath(dev):
    return f'/machine/peripheral/{dev}/virtio-backend'


def status(q, dev):
    return q.cmd('x-query-virtio-status', path=vpath(dev))


def broken(st):
    return st.get('broken') or any('NEEDS_RESET' in s for s in st['status'].get('statuses', []))


def blk_size(q, dev):
    for b in q.cmd('query-block'):
        if b.get('qdev', '').endswith(f'/{dev}/virtio-backend') or b.get('qdev') == dev or b.get('device') == dev:
            ident = {'device': b['device']} if b.get('device') else {'node-name': b['inserted']['node-name']}
            return b['inserted']['image']['virtual-size'], ident
    raise SystemExit(f'no block device for {dev}')


def main(a):
    if not a:
        print(__doc__)
        return 2
    q = Qmp()
    c = a[0]
    if c == 'health':
        bad = 0
        for dev in a[1:]:
            st = status(q, dev)
            ok = not broken(st)
            bad += not ok
            print(f"{dev}: {'ok' if ok else 'BROKEN (device needs reset)'}")
        return 1 if bad else 0
    if c == 'queues':
        n = status(q, a[1])['num-vqs']
        for i in range(n):
            r = q.cmd('x-query-virtio-queue-status', path=vpath(a[1]), queue=i)
            print(f"vq{i:<2} last_avail={r['last-avail-idx']:<6} used={r['used-idx']:<6} inuse={r['inuse']}")
        return 0
    if c == 'size':
        print(blk_size(q, a[1])[0])
        return 0
    if c == 'resize':
        dev, grow = a[1], int(a[2].lstrip('+'))
        size, ident = blk_size(q, dev)
        before = status(q, dev)['isr']
        t0 = time.time()
        q.cmd('block_resize', size=size + grow, **ident)
        seen = []
        while time.time() - t0 < 10:
            v = status(q, dev)['isr']
            if not seen or seen[-1][1] != v:
                seen.append((int((time.time() - t0) * 1000), v))
            time.sleep(0.02)
        cleared = next((ms for ms, v in seen if not v & 2), None)
        print(f'{dev}: {size} -> {size + grow} bytes; isr before {before}; isr changes (ms, value): {seen}')
        print(f'{dev}: config bit ' + (f'cleared by the driver after {cleared} ms' if cleared is not None
                                         else 'still set after 10 s (no config interrupt handled)'))
        return 0
    if c == 'reset':
        q.cmd('system_reset')
        return 0
    if c == 'pause':
        q.cmd('stop')
        return 0
    if c == 'cont':
        q.cmd('cont')
        return 0
    if c == 'kill':
        pid = int(open(os.path.join(WORK, 'qemu.pid')).read())
        os.kill(pid, signal.SIGKILL)
        print(f'SIGKILL qemu pid {pid}')
        return 0
    print(__doc__)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
