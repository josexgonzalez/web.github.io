#!/usr/bin/env python3
"""Offline offset verification — checks all firmware offsets against raw .sprx files.

Parses SPRX ELF headers to compute file-to-VA mapping, then verifies byte
patterns at each offset without requiring Ghidra.

Usage:
    python3 tools/verify_offsets.py                  # check all firmware versions
    python3 tools/verify_offsets.py 12.70 13.20      # check specific versions
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from offsets import SCENET, LC_GADGETS, LK_WRAPPERS, KERNEL
try:
    from chains.relapse_offsets import RELAPSE_OFFSETS
except ImportError:
    RELAPSE_OFFSETS = {}

FIRMWARE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'firmware')

LC_PATTERNS = {
    'pop_rdi':     b'\x5f\xc3',
    'pop_rsi':     b'\x5e\xc3',
    'pop_rdx':     b'\x5a\xc3',
    'pop_rax':     b'\x58\xc3',
    'pop_rcx':     b'\x59\xc3',
    'pivot':       b'\x48\x8b\x67\x38\x5f\xc3',
    'store':       b'\x48\x89\x07\xc3',
    'load_rdi':    b'\x48\x8b\x07\xc3',
    'ret':         b'\xc3',
    'pop_rbx_r14': b'\x5b\x41\x5e\xc3',
    'add_rax_rdi': b'\x48\x01\xf8\xc3',
    'call_rax':    b'\xff\xd0',
    'jmp_rax':     b'\xff\xe0',
    'memset_entry': b'\x55\x48\x89\xe5',
}

LK_GADGET_PATTERNS = {
    'pop_rbx_r14':          b'\x5b\x41\x5e\xc3',
    'mov_r8_rbx_call_r14':  b'\x49\x89\xd8\x41\xff\xd6',
    'clean_syscall':        b'\x49\x89\xca\x0f\x05\xc3',
}

LK_SYSCALL_NRS = {
    'read': 3, 'write': 4, 'close': 6, 'getpid': 20,
    'sendmsg': 28, 'recvfrom': 30, 'fcntl': 92, 'socket': 97,
    'connect': 98, 'setsockopt': 105, 'socketpair': 135,
}

LK_PROLOGUE_FUNCS = [
    'sysctlbyname', 'aio_submit_read', 'aio_wait_single',
    'aio_submit_rm', 'kernel_dlsym',
]

SCENET_PROLOGUE_FUNCS = [
    'sendnotif', 'dispatcher', 'signal_eventloop',
    'set_sysctl', 'get_sysctl',
]

SCENET_PLT_FUNCS = [
    'plt_memcpy', 'plt_socketex', 'plt_bind', 'plt_listen', 'plt_accept',
    'plt_ioctl', 'plt_read', 'plt_usleep', 'plt_pthread_create',
    'plt_pthread_join', 'plt_pthread_mutex_unlock',
]


def parse_elf_text_offset(data):
    """Parse SPRX ELF headers to find the .text segment's file-to-VA delta."""
    if data[:4] != b'\x7fELF':
        return 0

    e_phoff = struct.unpack_from('<Q', data, 32)[0]
    e_phentsize = struct.unpack_from('<H', data, 54)[0]
    e_phnum = struct.unpack_from('<H', data, 56)[0]

    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type = struct.unpack_from('<I', data, off)[0]
        if p_type == 1:  # PT_LOAD
            p_offset = struct.unpack_from('<Q', data, off + 8)[0]
            p_vaddr = struct.unpack_from('<Q', data, off + 16)[0]
            p_flags = struct.unpack_from('<I', data, off + 4)[0]
            if p_flags & 1:  # PF_X — executable
                return p_offset - p_vaddr
    return 0


def read_at_va(data, va, length, text_delta):
    """Read bytes from the file at the given virtual address."""
    file_off = va + text_delta
    if file_off < 0 or file_off + length > len(data):
        return None
    return data[file_off:file_off + length]


def verify_firmware(fw, verbose=True):
    fw_dir = os.path.join(FIRMWARE_DIR, fw)
    if not os.path.isdir(fw_dir):
        if verbose:
            print(f'  {fw}: firmware directory not found, skipping')
        return None

    sn = SCENET.get(fw)
    lc = LC_GADGETS.get(fw)
    lk = LK_WRAPPERS.get(fw)
    if not all([sn, lc, lk]):
        if verbose:
            print(f'  {fw}: no offsets defined, skipping')
        return None

    files = {}
    for lib, fname in [('N', 'libSceNet.sprx'), ('LC', 'libSceLibcInternal.sprx'), ('LK', 'libkernel_sys.sprx')]:
        path = os.path.join(fw_dir, fname)
        if not os.path.exists(path):
            if verbose:
                print(f'  {fw}: {fname} not found, skipping')
            return None
        with open(path, 'rb') as f:
            files[lib] = f.read()

    deltas = {lib: parse_elf_text_offset(data) for lib, data in files.items()}

    passed = 0
    failed = 0
    total = 0

    def check(lib, va, expected, label):
        nonlocal passed, failed, total
        total += 1
        actual = read_at_va(files[lib], va, len(expected), deltas[lib])
        if actual == expected:
            passed += 1
            if verbose:
                print(f'    PASS  {lib} 0x{va:05x} {expected.hex():20s} {label}')
        else:
            failed += 1
            actual_hex = actual.hex() if actual else 'OUT_OF_RANGE'
            print(f'    FAIL  {lib} 0x{va:05x} expected={expected.hex()} got={actual_hex} {label}')

    # LC gadgets
    for name, pattern in LC_PATTERNS.items():
        if name in lc:
            check('LC', lc[name], pattern, f'LC {name}')

    # LK gadgets
    for name, pattern in LK_GADGET_PATTERNS.items():
        if name in lk:
            check('LK', lk[name], pattern, f'LK {name}')

    # LK syscall stubs: mov rax, N = 48 C7 C0 XX 00 00 00
    for name, nr in LK_SYSCALL_NRS.items():
        if name in lk:
            if nr < 256:
                expected = struct.pack('<BBBB', 0x48, 0xC7, 0xC0, nr)
            else:
                expected = b'\x48\xc7\xc0' + struct.pack('<I', nr)[:3]
            check('LK', lk[name], expected, f'LK {name} (syscall {nr})')

    # LK prologue functions
    for name in LK_PROLOGUE_FUNCS:
        if name in lk:
            check('LK', lk[name], b'\x55\x48\x89\xe5', f'LK {name} prologue')

    # SCENET function prologues
    for name in SCENET_PROLOGUE_FUNCS:
        if name in sn:
            check('N', sn[name], b'\x55\x48\x89\xe5', f'N {name} prologue')

    # SCENET PLT stubs
    for name in SCENET_PLT_FUNCS:
        if name in sn:
            check('N', sn[name], b'\xff\x25', f'N {name} PLT stub')

    # SCENET sendnotif frame check (varies by generation)
    if 'sendnotif' in sn:
        at5 = read_at_va(files['N'], sn['sendnotif'] + 5, 7, deltas['N'])
        if at5 and at5[:3] == b'\x48\x81\xec':
            check('N', sn['sendnotif'] + 5, b'\x48\x81\xec\x38\x0c\x00\x00',
                  'N sendnotif SUB RSP,0xC38')
        else:
            check('N', sn['sendnotif'] + 4, b'\x41\x57\x41\x56\x53\x50\x49\x89',
                  'N sendnotif push r15;r14;rbx;rax;mov')

    if not verbose:
        status = 'PASS' if failed == 0 else 'FAIL'
        print(f'  {fw}: {passed}/{total} passed {f"({failed} FAILED)" if failed else ""}')
    else:
        print(f'  {fw}: {passed}/{total} passed, {failed} failed')

    return failed == 0


def _find_func_start(data, segments, va):
    """Scan backward from va to find the nearest function prologue (push rbp; mov rbp,rsp)."""
    def va_to_foff(v):
        for vaddr, foff, fsz, msz, flags in segments:
            if vaddr <= v < vaddr + fsz:
                return foff + (v - vaddr)
        return None
    prologue = b'\x55\x48\x89\xe5'
    for delta in range(4, 0x2000):
        check = va - delta
        foff = va_to_foff(check)
        if foff is not None and data[foff:foff+4] == prologue:
            return check
    return None


def _find_calls_to(data, segments, kbase, ret_va, target_va):
    """Find all E8 CALL sites to target_va within the same function as ret_va.

    Scans backward from ret_va to find the function prologue (55 48 89 E5),
    then forward to collect every CALL rel32 that resolves to target_va.
    Returns a list of return addresses (instruction after each CALL).
    """
    def va_to_foff(va):
        for vaddr, foff, fsz, msz, flags in segments:
            if vaddr <= va < vaddr + fsz:
                return foff + (va - vaddr)
        return None

    prologue = b'\x55\x48\x89\xe5'
    func_va = None
    for delta in range(0, 0x2000):
        check_va = ret_va - delta
        foff = va_to_foff(check_va)
        if foff is not None and data[foff:foff+4] == prologue:
            if delta > 4:
                func_va = check_va
                break
    if func_va is None:
        return []

    calls = []
    for scan_off in range(0, 0x1800):
        va = func_va + scan_off
        foff = va_to_foff(va)
        if foff is None or foff >= len(data) - 5:
            continue
        if data[foff] == 0xE8:
            rel32 = struct.unpack_from('<i', data, foff + 1)[0]
            dest = va + 5 + rel32
            if dest == target_va:
                calls.append(va + 5)
    return calls


def _load_kernel(fw_dir):
    """Load a kernel ELF or raw dump, returning (data, segments, kbase) or None."""
    kpath = os.path.join(fw_dir, 'x86_kernel.elf')
    if not os.path.exists(kpath):
        kpath = os.path.join(fw_dir, 'x86_kernel.bin')
    if not os.path.exists(kpath):
        return None

    with open(kpath, 'rb') as f:
        data = f.read()

    if data[:4] == b'\x7fELF':
        e_phoff = struct.unpack_from('<Q', data, 32)[0]
        e_phentsize = struct.unpack_from('<H', data, 54)[0]
        e_phnum = struct.unpack_from('<H', data, 56)[0]
        segments = []
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type = struct.unpack_from('<I', data, off)[0]
            if p_type != 1: continue
            p_flags = struct.unpack_from('<I', data, off + 4)[0]
            p_offset = struct.unpack_from('<Q', data, off + 8)[0]
            p_vaddr = struct.unpack_from('<Q', data, off + 16)[0]
            p_filesz = struct.unpack_from('<Q', data, off + 32)[0]
            p_memsz = struct.unpack_from('<Q', data, off + 40)[0]
            segments.append((p_vaddr, p_offset, p_filesz, p_memsz, p_flags))
        if not segments:
            return None
        return data, segments, segments[0][0]
    else:
        kbase = 0xffffffff80210000
        segments = [(kbase, 0, len(data), len(data), 0x7)]
        return data, segments, kbase


def verify_kernel(fw, verbose=True):
    """Verify KERNEL offsets against the actual kernel (ELF or raw dump)."""
    fw_dir = os.path.join(FIRMWARE_DIR, fw)
    ko = KERNEL.get(fw)
    if not ko:
        return None

    loaded = _load_kernel(fw_dir)
    if loaded is None:
        return None
    data, segments, kbase = loaded
    passed = 0
    failed = 0

    def seg_for(va):
        for vaddr, foff, fsz, msz, flags in segments:
            if vaddr <= va < vaddr + msz:
                return flags, foff + (va - vaddr) if (va - vaddr) < fsz else None
        return None, None

    for name, rva in sorted(ko.items()):
        va = kbase + rva
        flags, foff = seg_for(va)

        if flags is None:
            print(f'    FAIL  KERNEL {name}: base+0x{rva:x} not in any segment')
            failed += 1
            continue

        is_code = bool(flags & 1)
        is_write = bool(flags & 2)

        if name == 'rtmsg2_ret':
            if not is_code:
                print(f'    FAIL  KERNEL {name}: base+0x{rva:x} not in executable segment')
                failed += 1
                continue
            if foff is not None and foff >= 5 and foff < len(data):
                pre = data[foff-5]
                if pre != 0xE8:
                    print(f'    FAIL  KERNEL {name}: base+0x{rva:x} byte before is 0x{pre:02x}, expected E8 (CALL)')
                    failed += 1
                    continue
                rel32 = struct.unpack_from('<i', data, foff - 4)[0]
                call_target = va + rel32
                call_target_rva = call_target - kbase
                # rt_msg2 is called from two sites in sysctl_rtsock;
                # scan backward to find the containing function's prologue,
                # then forward to find both CALL sites to the same target.
                # rt_msg2 is a local rtsock function, not a distant utility.
                # Verify the CALL target is within ±0x1000 of the caller.
                func_start = _find_func_start(data, segments, va)
                if func_start and abs(call_target - func_start) > 0x1000:
                    print(f'    FAIL  KERNEL {name}: base+0x{rva:x} CALL target 0x{call_target:x} is too far from '
                          f'caller 0x{func_start:x} (rt_msg2 should be a local rtsock function)')
                    failed += 1
                    continue
                rt_msg2_calls = _find_calls_to(data, segments, kbase, va, call_target)
                if len(rt_msg2_calls) < 2:
                    print(f'    WARN  KERNEL {name}: CALL 0x{call_target:x} (only {len(rt_msg2_calls)} call site(s), expected 2)')
                    passed += 1
                elif rt_msg2_calls[-1] != va:
                    print(f'    FAIL  KERNEL {name}: base+0x{rva:x} is not the last CALL to rt_msg2 (0x{call_target:x})')
                    print(f'           call sites: {", ".join("0x%x" % c for c in rt_msg2_calls)}')
                    print(f'           expected: 0x{rt_msg2_calls[-1]:x} (offset 0x{rt_msg2_calls[-1]-kbase:x})')
                    failed += 1
                else:
                    passed += 1
                    if verbose:
                        print(f'    PASS  KERNEL {name}: base+0x{rva:x} [CALL rt_msg2@0x{call_target:x}, site 2/{len(rt_msg2_calls)}]')
            else:
                passed += 1
                if verbose:
                    print(f'    PASS  KERNEL {name}: base+0x{rva:x} [code]')
        elif name in ('allproc', 'cpus', 'ntpadj'):
            loc = 'BSS' if foff is None else ('writable' if is_write else 'read-only')
            passed += 1
            if verbose:
                note = '' if is_write else ' (read-only-after-init?)'
                print(f'    PASS  KERNEL {name}: base+0x{rva:x} [{loc}]{note}')
        else:
            passed += 1
            if verbose:
                print(f'    PASS  KERNEL {name}: base+0x{rva:x} [mapped]')

    if not verbose:
        status = 'PASS' if failed == 0 else 'FAIL'
        total = passed + failed
        print(f'  {fw} kernel: {passed}/{total} passed{f" ({failed} FAILED)" if failed else ""}')
    else:
        print(f'  {fw} kernel: {passed} passed, {failed} failed')

    return failed == 0


def verify_relapse_kernel(fw, verbose=True):
    """Verify relapse OID/rodata offsets against the kernel (ELF or raw dump)."""
    fw_dir = os.path.join(FIRMWARE_DIR, fw)
    ro = RELAPSE_OFFSETS.get(fw)
    if not ro:
        return None

    loaded = _load_kernel(fw_dir)
    if loaded is None:
        return None
    data, segments, kbase = loaded
    passed = 0
    failed = 0

    def read_va(va, length):
        for vaddr, foff, fsz, msz, flags in segments:
            if vaddr <= va < vaddr + msz:
                off_in = va - vaddr
                if off_in + length <= fsz:
                    return data[foff + off_in:foff + off_in + length]
        return None

    def in_segment(va):
        for vaddr, foff, fsz, msz, flags in segments:
            if vaddr <= va < vaddr + msz:
                return True
        return False

    # rodata_probe: bytes at this kernel address should match rodata_text
    if 'rodata_probe' in ro and 'rodata_text' in ro:
        rva = ro['rodata_probe']
        expected = ro['rodata_text']
        if isinstance(expected, str):
            expected = expected.encode()
        actual = read_va(kbase + rva, len(expected))
        if actual == expected:
            passed += 1
            if verbose:
                print(f'    PASS  RELAPSE rodata_probe: base+0x{rva:x} = {repr(expected.decode("ascii", errors="replace"))}')
        else:
            failed += 1
            print(f'    FAIL  RELAPSE rodata_probe: base+0x{rva:x} expected {expected.hex()} got {actual.hex() if actual else "unmapped"}')

    # OID addresses: each should be a valid kernel address
    for oid_name in ('oid_a', 'oid_b', 'oid_c'):
        oid = ro.get(oid_name)
        if not oid or not isinstance(oid, dict):
            continue
        for field, va in oid.items():
            if not isinstance(va, int) or va < kbase:
                continue
            if in_segment(va):
                passed += 1
            else:
                failed += 1
                print(f'    FAIL  RELAPSE {oid_name}.{field}: 0x{va:x} not mapped')

    # OID kind-value verification: the 4 bytes at the kind address should be
    # a valid sysctl kind with CTLTYPE_INT (low nibble 2) and non-zero.
    # Raw .bin dumps may have bit 31 (OID2) clear, so only check the type nibble.
    for oid_name in ('oid_a', 'oid_b', 'oid_c'):
        oid = ro.get(oid_name)
        if not oid or 'kind' not in oid:
            continue
        kind_rva = oid['kind']
        raw = read_va(kbase + kind_rva, 4)
        if raw is None:
            continue
        kind_val = struct.unpack('<I', raw)[0]
        if kind_val != 0 and (kind_val & 0xF) == 2:
            passed += 1
            if verbose:
                print(f'    PASS  RELAPSE {oid_name} kind value: 0x{kind_val:08x}')
        else:
            failed += 1
            print(f'    FAIL  RELAPSE {oid_name} kind value: 0x{kind_val:08x}'
                  f' (expected non-zero with CTLTYPE_INT, low nibble=2)')

    # OID name-pointer verification: the sysctl_oid struct has a name ptr
    # at kind+0x14 that points to a string in .rodata.  Follow it and check
    # the leaf name matches the expected sysctl (cpus/maxcpus/priority_scheduling/topology).
    _expected_names = {
        'oid_a': [b'cpus'],
        'oid_b': [b'maxcpus'],
        'oid_c': [b'priority_scheduling', b'topology'],
    }
    for oid_name, expected in _expected_names.items():
        oid = ro.get(oid_name)
        if not oid or 'kind' not in oid:
            continue
        kind_rva = oid['kind']
        name_ptr_va = kbase + kind_rva + 0x14
        raw = read_va(name_ptr_va, 8)
        if raw is None:
            continue
        name_va = struct.unpack('<Q', raw)[0]
        if name_va == 0:
            failed += 1
            print(f'    FAIL  RELAPSE {oid_name} name ptr is NULL at kind+0x14'
                  f' — kind 0x{kind_rva:x} likely points to wrong struct')
            continue
        name_bytes = read_va(name_va, 64)
        if name_bytes is None:
            if verbose:
                print(f'    SKIP  RELAPSE {oid_name} name ptr 0x{name_va:x} outside dump')
            continue
        name_str = name_bytes.split(b'\x00', 1)[0]
        if name_str in expected:
            passed += 1
            if verbose:
                print(f'    PASS  RELAPSE {oid_name} name: {name_str.decode()!r}')
        else:
            failed += 1
            print(f'    FAIL  RELAPSE {oid_name} name: got {name_str.decode(errors="replace")!r},'
                  f' expected {[e.decode() for e in expected]}')

    # walk_counter
    if 'walk_counter' in ro:
        rva = ro['walk_counter']
        if isinstance(rva, int) and in_segment(kbase + rva):
            passed += 1
            if verbose:
                print(f'    PASS  RELAPSE walk_counter: base+0x{rva:x} [mapped]')
        elif isinstance(rva, int):
            failed += 1
            print(f'    FAIL  RELAPSE walk_counter: base+0x{rva:x} not mapped')

    if not verbose and (passed + failed) > 0:
        total = passed + failed
        status = 'PASS' if failed == 0 else 'FAIL'
        print(f'  {fw} relapse: {passed}/{total} passed{f" ({failed} FAILED)" if failed else ""}')
    elif verbose and (passed + failed) > 0:
        print(f'  {fw} relapse: {passed} passed, {failed} failed')

    return failed == 0 if (passed + failed) > 0 else None


def main():
    versions = sys.argv[1:] if len(sys.argv) > 1 else sorted(
        SCENET.keys(), key=lambda v: [int(x) for x in v.split('.')])

    verbose = len(versions) <= 2
    print(f'Verifying {len(versions)} firmware version(s)...\n')

    results = {}
    kernel_results = {}
    relapse_results = {}
    for fw in versions:
        result = verify_firmware(fw, verbose=verbose)
        if result is not None:
            results[fw] = result
        kresult = verify_kernel(fw, verbose=verbose)
        if kresult is not None:
            kernel_results[fw] = kresult
        rresult = verify_relapse_kernel(fw, verbose=verbose)
        if rresult is not None:
            relapse_results[fw] = rresult

    print(f'\n{"=" * 50}')
    ok = sum(1 for v in results.values() if v)
    fail = sum(1 for v in results.values() if not v)
    kok = sum(1 for v in kernel_results.values() if v)
    kfail = sum(1 for v in kernel_results.values() if not v)
    rok = sum(1 for v in relapse_results.values() if v)
    rfail = sum(1 for v in relapse_results.values() if not v)
    print(f'Userland: {ok} passed, {fail} failed out of {len(results)} verified')
    print(f'Kernel:   {kok} passed, {kfail} failed out of {len(kernel_results)} verified')
    print(f'Relapse:  {rok} passed, {rfail} failed out of {len(relapse_results)} verified')
    total_fail = fail + kfail + rfail
    if fail:
        print(f'FAILED (userland): {[fw for fw, v in results.items() if not v]}')
    if kfail:
        print(f'FAILED (kernel): {[fw for fw, v in kernel_results.items() if not v]}')
    if rfail:
        print(f'FAILED (relapse): {[fw for fw, v in relapse_results.items() if not v]}')
    return 0 if total_fail == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
