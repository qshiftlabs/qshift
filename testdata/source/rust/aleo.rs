use snarkvm::prelude::{Account, PrivateKey, TestnetV0};

fn keys(data: &[u8]) {
    let private_key = PrivateKey::<TestnetV0>::new(&mut rand::rng()).unwrap();
    let account = Account::<TestnetV0>::try_from(private_key).unwrap();
    let signature = account.sign_bytes(data, &mut rand::rng()).unwrap();
    let _ = signature;
}
