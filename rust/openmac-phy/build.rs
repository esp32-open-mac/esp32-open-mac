use std::env;

fn main() {
    let target = env::var("TARGET").unwrap_or_default();
    println!("cargo:rustc-check-cfg=cfg(openmac_target_esp32)");
    println!("cargo:rustc-check-cfg=cfg(openmac_target_esp32s3)");
    println!("cargo:rerun-if-env-changed=OPENMAC_IDF_TARGET");

    let is_esp32 = target == "xtensa-esp32-none-elf"
        || env::var("OPENMAC_IDF_TARGET").ok().as_deref() == Some("esp32");
    if is_esp32 {
        println!("cargo:rustc-cfg=openmac_target_esp32");
    } else {
        println!("cargo:rustc-cfg=openmac_target_esp32s3");
    }
}
