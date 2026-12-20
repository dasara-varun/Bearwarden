output "server_ipv4" {
  description = "Create an A record for your domain pointing here"
  value       = hcloud_server.bearwarden.ipv4_address
}

output "server_ipv6" {
  description = "Create an AAAA record for your domain pointing here"
  value       = hcloud_server.bearwarden.ipv6_address
}

output "ssh_hint" {
  description = "Example SSH command (use your own key)"
  value       = "ssh root@${hcloud_server.bearwarden.ipv4_address}"
}
