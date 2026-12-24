import { describe, expect, it } from "vitest";
import {
	type InfraServer,
	visibleSections,
} from "@/components/dashboard/infrastructure/sections";

type Input = Parameters<typeof visibleSections>[0];

const permissions = {
	docker: { read: true },
	monitoring: { read: true },
	traefikFiles: { read: true },
	server: { read: true },
	schedule: { read: true },
	sandbox: { read: true },
} as Input["permissions"];

const remote: InfraServer = {
	serverId: "srv-1",
	name: "prod",
	ipAddress: "10.0.0.1",
	serverType: "deploy",
};

const showsSecurity = (input: Omit<Input, "permissions">) =>
	visibleSections({ permissions, ...input }).includes("security");

describe("security section visibility", () => {
	it("shows on the Dokploy server for owners and admins", () => {
		expect(showsSecurity({ role: "owner", isCloud: false })).toBe(true);
		expect(showsSecurity({ role: "admin", isCloud: false })).toBe(true);
	});

	it("stays hidden on the Dokploy server for other roles and on cloud", () => {
		expect(showsSecurity({ role: "member", isCloud: false })).toBe(false);
		expect(showsSecurity({ role: "owner", isCloud: true })).toBe(false);
	});

	it("shows on remote servers for any role with server.read", () => {
		expect(showsSecurity({ role: "member", server: remote })).toBe(true);
	});
});
