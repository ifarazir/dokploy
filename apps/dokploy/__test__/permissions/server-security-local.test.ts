import { beforeEach, describe, expect, it, vi } from "vitest";

const env = vi.hoisted(() => ({ isCloud: false, isDemo: false }));

const mocks = vi.hoisted(() => ({
	findServerById: vi.fn(),
	getAccessibleServerIds: vi.fn(),
	checkLocalServerAccess: vi.fn(),
	getFail2banStatus: vi.fn(),
	getExposedPorts: vi.fn(),
	getSshSecurity: vi.fn(),
	getPendingUpdates: vi.fn(),
	getServerActivity: vi.fn(),
	banFail2banIp: vi.fn(),
}));

vi.mock("@dokploy/server/services/permission", () => ({
	checkPermission: vi.fn(async () => undefined),
}));
vi.mock("@dokploy/server/constants", async (importOriginal) => ({
	...(await importOriginal<object>()),
	get IS_DEMO() {
		return env.isDemo;
	},
}));
vi.mock("@dokploy/server", () => ({
	get IS_CLOUD() {
		return env.isCloud;
	},
	LOCAL_SERVER_ID: "local",
	isAuditStreamEnabled: () => false,
	...mocks,
}));
vi.mock("@dokploy/server/lib/auth", () => ({ validateRequest: vi.fn() }));
vi.mock("@/server/api/utils/audit", () => ({
	audit: vi.fn(async () => undefined),
}));
vi.mock("@/server/api/utils/demo-privacy", () => ({
	hideServerDetails: async <T>(value: T) => value,
	isHiddenInDemo: () => false,
	maskContainerEnv: <T>(_: string, value: T) => value,
	maskToken: <T>(_: string, value: T) => value,
}));

const { serverSecurityRouter } = await import(
	"@/server/api/routers/server-security"
);

const callerFor = (role: string) =>
	serverSecurityRouter.createCaller({
		session: { userId: "user-1", activeOrganizationId: "org-a" },
		user: { id: "user-1", email: "user@example.com", role },
	} as Parameters<typeof serverSecurityRouter.createCaller>[0]);

const reads = [
	["fail2banStatus", mocks.getFail2banStatus],
	["exposedPorts", mocks.getExposedPorts],
	["sshSecurity", mocks.getSshSecurity],
	["pendingUpdates", mocks.getPendingUpdates],
	["activity", mocks.getServerActivity],
] as const;

describe("serverSecurity on the server Dokploy runs on", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		env.isCloud = false;
		env.isDemo = false;
		for (const [, read] of reads) read.mockResolvedValue({});
		mocks.checkLocalServerAccess.mockResolvedValue({
			authorized: true,
			hasRoot: true,
		});
	});

	it.each(reads)("%s reads the host for an admin", async (procedure, read) => {
		const connection = { username: "ubuntu", port: 2222 };
		await callerFor("admin")[procedure]({ serverId: "local", ...connection });
		expect(read).toHaveBeenCalledWith(connection);
		expect(mocks.findServerById).not.toHaveBeenCalled();
	});

	it("connects as root on port 22 by default", async () => {
		await callerFor("owner").activity({ serverId: "local" });
		expect(mocks.getServerActivity).toHaveBeenCalledWith({
			username: "root",
			port: 22,
		});
	});

	it.each(reads)(
		"%s rejects a member with server.read",
		async (procedure, read) => {
			await expect(
				callerFor("member")[procedure]({ serverId: "local" }),
			).rejects.toMatchObject({ code: "UNAUTHORIZED" });
			expect(read).not.toHaveBeenCalled();
		},
	);

	it("rejects the access check for a member", async () => {
		await expect(
			callerFor("member").localAccess({ username: "root", port: 22 }),
		).rejects.toMatchObject({ code: "UNAUTHORIZED" });
		expect(mocks.checkLocalServerAccess).not.toHaveBeenCalled();
	});

	it("is not available on Dokploy Cloud", async () => {
		env.isCloud = true;
		await expect(
			callerFor("owner").activity({ serverId: "local" }),
		).rejects.toMatchObject({ code: "BAD_REQUEST" });
		expect(mocks.getServerActivity).not.toHaveBeenCalled();
	});

	it("is hidden in the demo", async () => {
		env.isDemo = true;
		await expect(
			callerFor("owner").activity({ serverId: "local" }),
		).rejects.toMatchObject({ code: "FORBIDDEN" });
		expect(mocks.getServerActivity).not.toHaveBeenCalled();
	});

	it("still checks access to a registered server", async () => {
		mocks.findServerById.mockResolvedValue({
			organizationId: "org-b",
			sshKeyId: "key-1",
		});
		mocks.getAccessibleServerIds.mockResolvedValue(new Set(["srv-1"]));
		await expect(
			callerFor("owner").activity({ serverId: "srv-1" }),
		).rejects.toMatchObject({ code: "UNAUTHORIZED" });
		expect(mocks.getServerActivity).not.toHaveBeenCalled();
	});

	it("does not accept changes to the host", async () => {
		mocks.findServerById.mockRejectedValue(new Error("Server not found"));
		await expect(
			callerFor("owner").banIp({ serverId: "local", ip: "198.51.100.7" }),
		).rejects.toThrow("Server not found");
		expect(mocks.banFail2banIp).not.toHaveBeenCalled();
	});
});
