fn main() {
    if std::env::var("TARGET").as_deref() == Ok("wasm32-wasip1") {
        // Rust's WASI command adapter exits after _start. Export the no-argument language
        // entry point for the worker's session instance; stateless hosts still use _start.
        println!("cargo:rustc-link-arg-bin=smokeglass-wasm=--export=__main_void");
    }
}
