# Production-shaped Vault server: integrated storage, TLS 1.3 only. Run at least three nodes in different zones.
ui            = false
cluster_name  = "obs"
api_addr      = "https://vault.obs.internal:8200"
cluster_addr  = "https://vault-0.obs.internal:8201"
disable_mlock = true   # required with integrated storage; turn swap off on the host instead

storage "raft" {
  path    = "/vault/data"
  node_id = "vault-0"
}

listener "tcp" {
  address         = "0.0.0.0:8200"
  cluster_address = "0.0.0.0:8201"
  tls_cert_file   = "/vault/tls/vault.crt"
  tls_key_file    = "/vault/tls/vault.key"
  tls_min_version = "tls13"
}

# Auto-unseal keeps restarts unattended. Choose the bank's HSM or cloud KMS and uncomment.
# seal "pkcs11" { ... }
