use qux_pqc::{SecurityLevel, dsa, kem};

pub fn generate_keys() {
    // Generate KEM key pair
    let kem_keys = kem::generate_keypair(SecurityLevel::Level5).unwrap();

    // Encapsulate shared secret
    let (ciphertext, shared_secret) = kem::encapsulate(&kem_keys.public_key).unwrap();

    // Decapsulate to recover shared secret
    let recovered = kem::decapsulate(&ciphertext, &kem_keys.secret_key).unwrap();
    assert_eq!(shared_secret, recovered);

    // Generate DSA key pair and sign
    let dsa_keys = dsa::generate_keypair(SecurityLevel::Level5).unwrap();
    let message = b"Hello, quantum-safe world!";
    let signature = dsa::sign(message, &dsa_keys.secret_key).unwrap();
    assert!(dsa::verify(message, &signature, &dsa_keys.public_key).unwrap());
}
