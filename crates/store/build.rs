fn main() {
    // sqlx::migrate! tracks the files it saw, but a new migration must rebuild the library too.
    println!("cargo:rerun-if-changed=migrations");
}
