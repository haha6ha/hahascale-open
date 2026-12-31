use scrypt::{scrypt, Params};

/// What the server receives in place of the password. It gives the salt of the account, and
/// computes the same for clients before 2.2.0.
pub fn password_proof(password: &str, salt: &str) -> String {
    let mut out = [0; 32];
    let params = Params::new(15, 8, 3, 32).expect("fixed parameters");
    scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut out).expect("fixed length");
    out.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    /// Computed by crypto.scryptSync of Node.js, which the server uses.
    #[test]
    fn same_as_the_server() {
        assert_eq!(super::password_proof("密码 secret1", "c2FsdC1vZi10aGUtYWNjb3VudC0wMTIzNDU2Nzg5YWI"), "6925a9780bade6d50896b39193e4e5e6977d0b44351c6a2cc262c31fbec85b02");
    }
}
