mod resource;

fn main() {
    println!("cargo:rerun-if-changed=resource.rs");
    resource::embed("../src/Link.ico", "app.manifest", &[]);
}
