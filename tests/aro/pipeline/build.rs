fn main() {
    println!("cargo:rerun-if-env-changed=ARO_LIB_DIR");
    let lib = std::env::var("ARO_LIB_DIR").expect("build via tests/aro/benchmark.py");
    println!("cargo:rerun-if-changed={lib}/libaro.a");
    println!("cargo:rustc-link-search=native={lib}");
    println!("cargo:rustc-link-lib=static=aro");
}
