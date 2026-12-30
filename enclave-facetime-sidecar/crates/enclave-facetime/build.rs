fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/qr.proto");
    println!("cargo:rerun-if-changed=proto/avconference.proto");

    let mut config = prost_build::Config::new();
    config.compile_protos(&["proto/qr.proto", "proto/avconference.proto"], &["proto"])?;
    Ok(())
}
