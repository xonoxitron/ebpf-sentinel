use anyhow::{anyhow, Context as _};
use aya_build::Toolchain;

fn main() -> anyhow::Result<()> {
    println!("cargo:rerun-if-changed=proto/sentinel.proto");
    println!("cargo:rerun-if-changed=proto/cri/api.proto");
    println!("cargo:rerun-if-changed=../sentinel-common/src");
    println!("cargo:rerun-if-changed=../sentinel-ebpf/src");
    println!("cargo:rerun-if-changed=../sentinel-ebpf/Cargo.toml");

    let protoc = protoc_bin_vendored::protoc_bin_path().context("locate vendored protoc")?;
    std::env::set_var("PROTOC", protoc);

    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&["proto/sentinel.proto"], &["proto/"])
        .context("compile sentinel protos")?;

    tonic_build::configure()
        .build_server(false)
        .build_client(true)
        .compile_protos(&["proto/cri/api.proto"], &["proto/cri/"])
        .context("compile cri protos")?;

    let cargo_metadata::Metadata { packages, .. } = cargo_metadata::MetadataCommand::new()
        .no_deps()
        .exec()
        .context("MetadataCommand::exec")?;
    let ebpf_package = packages
        .into_iter()
        .find(|cargo_metadata::Package { name, .. }| name == "sentinel-ebpf")
        .ok_or_else(|| anyhow!("sentinel-ebpf package not found"))?;
    let cargo_metadata::Package {
        name,
        manifest_path,
        ..
    } = ebpf_package;
    let ebpf_package = aya_build::Package {
        name: name.as_str(),
        root_dir: manifest_path
            .parent()
            .ok_or_else(|| anyhow!("no parent for {manifest_path}"))?
            .as_str(),
        ..Default::default()
    };
    aya_build::build_ebpf([ebpf_package], Toolchain::default())
}
