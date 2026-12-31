#[path = "../client/resource.rs"]
mod resource;

fn main() {
    println!("cargo:rerun-if-changed=../client/resource.rs");
    resource::embed("../src/Link.ico", "../client/app.manifest", &[]);
}
