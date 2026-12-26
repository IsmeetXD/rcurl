fn main() {
    println!("cargo:rerun-if-changed=src/c_shim.c");
    cc::Build::new()
        .file("src/c_shim.c")
        .warnings(false)
        .compile("rcurl_c_shim");
}
