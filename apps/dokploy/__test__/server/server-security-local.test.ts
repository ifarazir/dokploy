import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
	findServerById: vi.fn(),
	getLocalServer: vi.fn(),
	openSshChannel: vi.fn(),
}));

vi.mock("@dokploy/server/services/server", () => ({
	findServerById: mocks.findServerById,
}));
vi.mock("@dokploy/server/services/web-server-settings", () => ({
	getWebServerSettings: vi.fn(async () => ({ serverIp: "203.0.113.1" })),
}));
vi.mock("@dokploy/server/utils/servers/local-server", () => ({
	getLocalServer: mocks.getLocalServer,
}));
vi.mock("@dokploy/server/utils/process/sshPool", () => ({
	openSshChannel: mocks.openSshChannel,
}));

const {
	checkLocalServerAccess,
	getExposedPorts,
	getFail2banStatus,
	getServerActivity,
	getSshSecurity,
} = await import("@dokploy/server/services/server-security");

const connection = { username: "ubuntu", port: 2222 };
const localServer = {
	serverId: "local",
	ipAddress: "172.18.0.1",
	...connection,
	sshKey: { privateKey: "key" },
};

const respondWith = async (stdout: string) => {
	const { EventEmitter } = await import("node:events");
	mocks.openSshChannel.mockImplementation(async () => {
		const channel = Object.assign(new EventEmitter(), {
			stderr: new EventEmitter(),
		});
		setTimeout(() => {
			channel.emit("data", Buffer.from(stdout));
			channel.emit("close", 0);
		});
		return { client: new EventEmitter(), channel };
	});
};

// Puts an unprivileged `id` and a refusing `sudo` first on the PATH, so it behaves the same for any test user.
const runWithoutSudo = (script: string) => {
	const bin = mkdtempSync(join(tmpdir(), "no-sudo-"));
	try {
		writeFileSync(join(bin, "id"), "#!/bin/sh\necho 1000\n", { mode: 0o755 });
		writeFileSync(join(bin, "sudo"), "#!/bin/sh\nexit 1\n", { mode: 0o755 });
		return spawnSync("sh", ["-c", script], {
			encoding: "utf8",
			env: {
				...process.env,
				PATH: `${bin}:/usr/sbin:/usr/bin:/sbin:/bin`,
				HOME: bin,
			},
		});
	} finally {
		rmSync(bin, { recursive: true, force: true });
	}
};

describe("security of the server Dokploy runs on", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		mocks.getLocalServer.mockResolvedValue(localServer);
	});

	it("reads the host over SSH instead of looking up a registered server", async () => {
		await respondWith(
			"<<ss\ntcp LISTEN 0 4096 0.0.0.0:5432 0.0.0.0:*\n<<containers\n<<services\n<<ufw\ninstalled=false\n",
		);

		const { ports } = await getExposedPorts(connection);

		expect(ports).toMatchObject([{ port: 5432, risk: "high" }]);
		expect(mocks.getLocalServer).toHaveBeenCalledWith(connection);
		expect(mocks.openSshChannel.mock.calls[0]?.[0]).toBe(localServer);
		expect(mocks.findServerById).not.toHaveBeenCalled();
	});

	it("reports access once the host accepts the key", async () => {
		await respondWith("root\n");
		await expect(checkLocalServerAccess(connection)).resolves.toEqual({
			authorized: true,
			hasRoot: true,
		});
	});

	it("reports a user that can log in but has no sudo", async () => {
		await respondWith("");
		await expect(checkLocalServerAccess(connection)).resolves.toEqual({
			authorized: true,
			hasRoot: false,
		});
	});

	it("reports a rejected key as not authorized", async () => {
		mocks.openSshChannel.mockRejectedValue(
			Object.assign(new Error("All configured authentication methods failed"), {
				level: "client-authentication",
			}),
		);
		await expect(checkLocalServerAccess(connection)).resolves.toEqual({
			authorized: false,
			hasRoot: false,
		});
	});

	it("keeps connection failures as errors", async () => {
		mocks.openSshChannel.mockRejectedValue(
			Object.assign(new Error("connect ECONNREFUSED 172.18.0.1:2222"), {
				level: "client-socket",
			}),
		);
		await expect(checkLocalServerAccess(connection)).rejects.toThrow(
			"ECONNREFUSED",
		);
	});
});

describe("security reads that need root", () => {
	const remoteServer = {
		serverId: "srv-1",
		sshKeyId: "key-1",
		username: "deploy",
		port: 22,
		sshKey: { privateKey: "key" },
	};

	beforeEach(() => {
		vi.clearAllMocks();
		mocks.findServerById.mockResolvedValue(remoteServer);
	});

	it.each([
		["fail2ban", getFail2banStatus],
		["exposed ports", getExposedPorts],
		["ssh", getSshSecurity],
		["activity", getServerActivity],
	])("%s fails instead of reporting defaults without sudo", async (_, read) => {
		await respondWith("");
		await read("srv-1");
		const exec = vi.fn();
		mocks.openSshChannel.mock.calls[0]?.[1]({ exec }, vi.fn());
		const script: string = exec.mock.calls[0]?.[0];

		const { status, stdout, stderr } = runWithoutSudo(script);
		expect(status).toBe(1);
		expect(stdout).toBe("");
		expect(stderr).toContain("can't run sudo without a password");
	});
});
