import fs from "node:fs";
import path from "node:path";
import { paths } from "../../constants";
import { execAsync } from "../process/execAsync";

export const LOCAL_SERVER_ID = "local";

export interface LocalServerConnection {
	username: string;
	port: number;
}

const isWSL = async () => {
	try {
		const { stdout } = await execAsync("uname -r");
		return stdout.includes("microsoft");
	} catch {
		return false;
	}
};

const isDockerDesktop = async () => {
	try {
		const { stdout } = await execAsync("getent hosts host.docker.internal");
		return !!stdout.trim();
	} catch {
		return false;
	}
};

export const getDockerHost = async (): Promise<string> => {
	if (process.env.NODE_ENV === "production") {
		const isLinux =
			process.platform === "linux"
				? (await Promise.all([isWSL(), isDockerDesktop()])).every((v) => !v)
				: false;

		if (isLinux) {
			try {
				// Try to get the Docker bridge IP first
				const { stdout } = await execAsync(
					"ip route | awk '/default/ {print $3}'",
				);

				const hostIp = stdout.trim();
				if (!hostIp) {
					throw new Error("Failed to get Docker host IP");
				}

				return hostIp;
			} catch (error) {
				console.error("Failed to get Docker host IP:", error);
				return "172.17.0.1"; // Default Docker bridge network IP
			}
		}

		return "host.docker.internal";
	}

	return "localhost";
};

let keyGeneration: Promise<unknown> | undefined;

/** Returns the private key Dokploy uses to log in to its own host, generating it on first use. */
export const setupLocalServerSSHKey = async () => {
	const { SSH_PATH } = paths(true);
	const sshKeyPath = path.join(SSH_PATH, "auto_generated-dokploy-local");

	if (keyGeneration || !fs.existsSync(sshKeyPath)) {
		// Two ssh-keygen runs at once would leave the second one waiting on the overwrite prompt.
		keyGeneration ??= execAsync(
			`ssh-keygen -t rsa -b 4096 -f ${sshKeyPath} -N "" -C "dokploy-local-access"`,
		).finally(() => {
			keyGeneration = undefined;
		});
		await keyGeneration;
	}

	return fs.readFileSync(sshKeyPath, "utf8");
};

/** Dokploy runs in a container, so commands for its own host go over SSH like on any other server. */
export const getLocalServer = async ({
	username,
	port,
}: LocalServerConnection) => ({
	serverId: LOCAL_SERVER_ID,
	ipAddress: await getDockerHost(),
	port,
	username,
	sshKey: { privateKey: await setupLocalServerSSHKey() },
});
