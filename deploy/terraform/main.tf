# Starter module: one hardened Docker host running the single-node Bearwarden
# self-host stack via cloud-init. DNS is intentionally left to your provider
# (create an A/AAAA record for var.domain pointing at output.server_ipv4).
# Control-plane mode is optional and expects its own TLS/reverse-proxy setup;
# see deploy/terraform/README.md before enabling it.

resource "hcloud_ssh_key" "default" {
  count      = length(var.ssh_public_keys) > 0 ? 1 : 0
  name       = "${var.name}-key"
  public_key = var.ssh_public_keys[0]
}

resource "hcloud_firewall" "bearwarden" {
  name = "${var.name}-fw"

  rule {
    description = "SSH"
    direction   = "in"
    protocol    = "tcp"
    port        = "22"
    source_ips  = ["0.0.0.0/0", "::/0"]
  }

  rule {
    description = "HTTP (ACME redirect)"
    direction   = "in"
    protocol    = "tcp"
    port        = "80"
    source_ips  = ["0.0.0.0/0", "::/0"]
  }

  rule {
    description = "HTTPS (TCP)"
    direction   = "in"
    protocol    = "tcp"
    port        = "443"
    source_ips  = ["0.0.0.0/0", "::/0"]
  }

  rule {
    description = "HTTPS (QUIC/HTTP3)"
    direction   = "in"
    protocol    = "udp"
    port        = "443"
    source_ips  = ["0.0.0.0/0", "::/0"]
  }
}

resource "hcloud_server" "bearwarden" {
  name         = var.name
  image        = "ubuntu-24.04"
  server_type  = var.server_type
  location     = var.location
  firewall_ids = [hcloud_firewall.bearwarden.id]

  ssh_keys = length(hcloud_ssh_key.default) > 0 ? [hcloud_ssh_key.default[0].id] : []

  public_net {
    ipv4_enabled = true
    ipv6_enabled = true
  }

  user_data = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    domain                = var.domain
    acme_email            = var.acme_email
    repo_url              = var.bearwarden_repo_url
    ref                   = var.bearwarden_ref
    install_control_plane = var.install_control_plane
    control_plane_env     = var.control_plane_env
  })

  labels = {
    app     = "bearwarden"
    managed = "terraform"
  }
}
