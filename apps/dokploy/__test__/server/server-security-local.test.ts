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

const { checkLocalServerAccess, getExposedPorts } = await import(
	"@dokploy/server/services/server-security"
);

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
		await respondWith("");
		await expect(checkLocalServerAccess(connection)).resolves.toEqual({
			authorized: true,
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
