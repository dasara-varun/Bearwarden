variable "hcloud_token" {
  description = "Hetzner Cloud API token with Read/Write access"
  type        = string
  sensitive   = true
}

variable "name" {
  description = "Prefix for server and firewall names"
  type        = string
  default     = "bearwarden"
}

variable "location" {
  description = "Hetzner location"
  type        = string
  default     = "nbg1"
}

variable "server_type" {
  description = "Hetzner server type (CX22 is enough for a small self-host)"
  type        = string
  default     = "cx22"
}

variable "ssh_public_keys" {
  description = "SSH public key strings to register with Hetzner; the first one is added to the server"
  type        = list(string)
  default     = []
}

variable "domain" {
  description = "Public hostname (DNS A/AAAA must point at this server before install)"
  type        = string
}

variable "acme_email" {
  description = "Contact email for ACME/Caddy"
  type        = string
}

variable "bearwarden_repo_url" {
  description = "Git URL of a Bearwarden checkout to deploy (replace placeholder with your fork)"
  type        = string
  default     = "https://github.com/dasara-varun/Bearwarden.git"
}

variable "bearwarden_ref" {
  description = "Git ref (branch/tag/commit) to deploy"
  type        = string
  default     = "main"
}

variable "install_control_plane" {
  description = "Also start the hosted control-plane Compose stack"
  type        = bool
  default     = false
}

variable "control_plane_env" {
  description = "Additional environment lines for the control plane (.env format); ignored unless install_control_plane is true"
  type        = string
  default     = ""
  sensitive   = true
}
