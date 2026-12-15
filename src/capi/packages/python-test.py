# Copyright (C) 2026 Benjamin Rosseaux. Distributed under the zlib license.
import ctypes as c
from threading import Thread
from rosseaux_rnl import lib, HostConfig, ChannelSnapshot, OK, ERROR

assert c.sizeof(HostConfig) == 336 and c.sizeof(ChannelSnapshot) == 72
assert not lib.rnl_host_create(0)
assert b"channels" in lib.rnl_last_error()
errors = []


def worker():
    assert lib.rnl_host_flush(None) == ERROR
    errors.append(lib.rnl_last_error())


thread = Thread(target=worker)
thread.start()
thread.join()
assert len(errors) == 1 and b"flush" in errors[0]
assert b"channels" in lib.rnl_last_error()

host = lib.rnl_host_create(2)
assert host
try:
    config = HostConfig()
    assert lib.rnl_host_get_config(host, c.byref(config), c.sizeof(config)) == OK
    assert config.channels == 2 and config.mtu == 900
    config.kinds[1] = 4
    assert lib.rnl_host_configure(host, c.byref(config), c.sizeof(config)) == OK
finally:
    assert lib.rnl_host_destroy(host) == OK
print("Python wheel consumer passed")
