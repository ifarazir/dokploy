import { generateOpenApiDocument } from "@dokploy/trpc-openapi";
import { expect, it } from "vitest";
import { appRouter } from "@/server/api/root";

// One query with an unsupported input fails the document for every endpoint.
it("generates the OpenAPI document for the whole router", () => {
	const { paths } = generateOpenApiDocument(appRouter, {
		title: "Dokploy API",
		version: "1.0.0",
		baseUrl: "http://localhost/api",
	});
	const parameters = paths?.["/serverSecurity.activity"]?.get?.parameters ?? [];
	expect(
		parameters.map((parameter) => "name" in parameter && parameter.name),
	).toEqual(["serverId", "username", "port"]);
});
