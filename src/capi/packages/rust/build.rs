// Copyright (C) 2026 Benjamin Rosseaux. Distributed under the zlib license.
fn main() {
    println!("cargo:rerun-if-env-changed=RNL_LIB_DIR");
    if let Some(dir) = std::env::var_os("RNL_LIB_DIR") {
        let path = std::path::PathBuf::from(dir);
        println!("cargo:rustc-link-search=native={}", path.display());
    }
    println!("cargo:rustc-link-lib=dylib=RNLC");
}
