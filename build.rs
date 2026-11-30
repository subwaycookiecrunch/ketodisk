fn main() {
    println!("cargo:rerun-if-changed=native/apfs_shim.c");
    println!("cargo:rerun-if-changed=native/apfs_shim.h");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        cc::Build::new()
            .file("native/apfs_shim.c")
            .flag("-std=c11")
            .extra_warnings(true)
            .warnings_into_errors(true)
            .compile("ketodisk_apfs");
        println!("cargo:rustc-link-lib=compression");
        println!("cargo:rustc-link-lib=proc");
    }
}
