// Only root can read Dokploy's SSH folder, and minimal images run as root without sudo installed.
export const ALLOW_LOCAL_ACCESS_COMMAND = `mkdir -p $HOME/.ssh && \\
chmod 700 $HOME/.ssh && \\
touch $HOME/.ssh/authorized_keys && \\
chmod 600 $HOME/.ssh/authorized_keys && \\
$([ "$(id -u)" -eq 0 ] || echo sudo) cat /etc/dokploy/ssh/auto_generated-dokploy-local.pub >> $HOME/.ssh/authorized_keys && \\
echo "✓ Dokploy SSH key added successfully. Go back to Dokploy to reconnect."`;

export const ALLOW_PASSWORDLESS_SUDO_COMMAND = `echo "$(id -un) ALL=(ALL) NOPASSWD:ALL" | sudo tee /etc/sudoers.d/dokploy`;
