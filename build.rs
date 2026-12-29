//! Packs the icons and builds the GTK workaround before the app itself.

/// Runs before every build.
fn main() {
    // Icons go into the app, so it does not depend on the icon theme.
    glib_build_tools::compile_resources(
        &["data"],
        "data/ca-desk.gresource.xml",
        "ca-desk.gresource",
    );
    wayland_compat();
}

/// Builds the workaround for GTK older than 4.20.
fn wayland_compat() {
    println!("cargo:rerun-if-changed=src/wayland_compat.c");
    cc::Build::new()
        .file("src/wayland_compat.c")
        .warnings_into_errors(true)
        .cargo_metadata(false)
        .compile("wayland_compat");
    let out = std::env::var("OUT_DIR").expect("cargo sets OUT_DIR");
    // Link the whole library into the app and let GTK find the function in it.
    println!(
        "cargo:rustc-link-arg-bins=-Wl,--whole-archive,{out}/libwayland_compat.a,--no-whole-archive"
    );
    println!("cargo:rustc-link-arg-bins=-Wl,--export-dynamic-symbol=wl_proxy_add_listener");
}
