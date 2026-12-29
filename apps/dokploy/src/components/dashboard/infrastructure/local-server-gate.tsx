import copy from "copy-to-clipboard";
import { Copy, KeyRound } from "lucide-react";
import type { ReactNode } from "react";
import { toast } from "sonner";
import {
	ConnectingState,
	ErrorState,
} from "~/components/dashboard/settings/servers/security/section-header";
import LocalServerConfig, {
	type LocalServerConnection,
	useLocalServerData,
} from "~/components/dashboard/settings/web-server/local-server-config";
import { AlertBlock } from "~/components/shared/alert-block";
import { Button } from "~/components/ui/button";
import {
	ALLOW_LOCAL_ACCESS_COMMAND,
	ALLOW_PASSWORDLESS_SUDO_COMMAND,
} from "~/lib/local-server-access";
import { api } from "~/utils/api";

export const LocalServerGate = ({
	children,
}: {
	children: (connection: LocalServerConnection) => ReactNode;
}) => {
	const connection = useLocalServerData();
	const { data, error, isPending, isFetching, refetch } =
		api.serverSecurity.localAccess.useQuery(connection, {
			retry: false,
			staleTime: 60_000,
			// Each check without an authorized key is a failed login, which Fail2ban may count.
			refetchOnWindowFocus: false,
		});

	const renderContent = () => {
		if (isPending) return <ConnectingState label="Connecting to the server" />;
		if (error) {
			return (
				<ErrorState
					message={error.message}
					onRetry={() => refetch()}
					isRetrying={isFetching}
				/>
			);
		}
		if (!data.authorized) {
			return (
				<SetupStep
					title="Allow Dokploy to connect to its own server"
					command={ALLOW_LOCAL_ACCESS_COMMAND}
					onRetry={() => refetch()}
					isRetrying={isFetching}
				>
					Dokploy runs in a container and reads the server's security settings
					over SSH. Run this command once on the server as{" "}
					<span className="font-mono text-foreground">
						{connection.username}
					</span>
					, or change the user in the connection settings above.
				</SetupStep>
			);
		}
		if (!data.hasRoot) {
			return (
				<SetupStep
					title="Dokploy needs root access to read the security settings"
					command={ALLOW_PASSWORDLESS_SUDO_COMMAND}
					onRetry={() => refetch()}
					isRetrying={isFetching}
				>
					<span className="font-mono text-foreground">
						{connection.username}
					</span>{" "}
					can log in but can't run sudo without a password. Run this command on
					the server as that user to allow it, or change the user in the
					connection settings above.
				</SetupStep>
			);
		}
		return (
			<>
				<AlertBlock>
					This is a read-only view. Security changes to the server Dokploy runs
					on have to be made on the server itself.
				</AlertBlock>
				{children(connection)}
			</>
		);
	};

	return (
		<div className="flex flex-col gap-4">
			<LocalServerConfig />
			{renderContent()}
		</div>
	);
};

const SetupStep = ({
	title,
	command,
	children,
	onRetry,
	isRetrying,
}: {
	title: string;
	command: string;
	children: ReactNode;
	onRetry: () => void;
	isRetrying: boolean;
}) => (
	<div className="flex flex-col gap-4 rounded-lg border border-border p-4">
		<div className="flex items-start gap-3">
			<KeyRound className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
			<div className="flex flex-col gap-1">
				<span className="text-sm font-medium">{title}</span>
				<p className="text-[14px] leading-relaxed text-muted-foreground">
					{children}
				</p>
			</div>
		</div>
		<pre className="overflow-x-auto rounded-md bg-muted p-3 font-mono text-xs">
			{command}
		</pre>
		<div className="flex justify-end gap-2">
			<Button
				variant="outline"
				size="sm"
				onClick={() => {
					copy(command);
					toast.success("Command copied");
				}}
			>
				<Copy className="size-3.5" />
				Copy command
			</Button>
			<Button size="sm" onClick={onRetry} isLoading={isRetrying}>
				Check again
			</Button>
		</div>
	</div>
);
