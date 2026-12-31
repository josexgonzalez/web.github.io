"""Payload registry.

Each payload provides a setup function:
    setup(N, buf_off, fw, diag, **kw) -> (build_cb, run_fn)

    build_cb(r):              add payload-specific ROP to the bootstrap chain
    run_fn(conn, N, LC, LK, kernel_base, fw, ko, **kw) -> (success, msg, send_done)
        send_done(msg):       build + send the finalization chain, wait for ack
"""

_PAYLOADS = {}


def register(name, setup_path):
    _PAYLOADS[name] = setup_path


def get_payload_setup(name):
    path = _PAYLOADS.get(name)
    if path is None:
        raise ValueError(f'Unknown payload: {name}')
    mod_name, func_name = path.rsplit('.', 1)
    import importlib
    mod = importlib.import_module(mod_name)
    return getattr(mod, func_name)


register('relapse', 'chains.relapse.payload_setup')
