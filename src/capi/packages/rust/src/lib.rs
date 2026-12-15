// Copyright (C) 2026 Benjamin Rosseaux. Distributed under the zlib license.
//! Raw RNL bindings. The caller owns handles and copies received bytes before the next poll.
#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

include!("bindings.rs");

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{size_of, MaybeUninit};

    #[test]
    fn config_round_trip() {
        unsafe {
            assert_eq!(rnl_abi_version(), RNL_ABI_VERSION);
            assert_eq!(size_of::<rnl_host_config>(), 336);
            let host = rnl_host_create(2);
            assert!(!host.is_null());
            let mut cfg = MaybeUninit::<rnl_host_config>::uninit();
            let size = size_of::<rnl_host_config>() as u32;
            assert_eq!(rnl_host_get_config(host, cfg.as_mut_ptr(), size), 0);
            let mut cfg = cfg.assume_init();
            assert_eq!(cfg.channels, 2);
            cfg.kinds[1] = RNL_RELIABLE_SEQUENCED;
            assert_eq!(rnl_host_configure(host, &cfg, size), 0);
            assert_eq!(rnl_host_destroy(host), 0);
        }
    }
}
