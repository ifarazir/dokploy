import { standardSchemaResolver as zodResolver } from "@hookform/resolvers/standard-schema";
import { Settings } from "lucide-react";
import { useId, useMemo, useSyncExternalStore } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import {
	Accordion,
	AccordionContent,
	AccordionItem,
	AccordionTrigger,
} from "~/components/ui/accordion";
import { Button, buttonVariants } from "~/components/ui/button";
import {
	Form,
	FormControl,
	FormField,
	FormItem,
	FormLabel,
	FormMessage,
} from "~/components/ui/form";
import { Input } from "~/components/ui/input";
import { cn } from "~/lib/utils";

const Schema = z.object({
	port: z
		.number()
		.min(1, "Port must be higher than 0")
		.max(65_535, "Port must be 65535 or lower"),
	username: z.string().min(1, "Username is required"),
});

type Schema = z.infer<typeof Schema>;

export type LocalServerConnection = Schema;

const DEFAULT_LOCAL_SERVER_DATA: Schema = {
	port: 22,
	username: "root",
};

const STORAGE_KEY = "localServerData";

const readStorage = () => {
	try {
		return localStorage.getItem(STORAGE_KEY);
	} catch {
		return null;
	}
};

const parseLocalServerData = (stored: string | null) => {
	try {
		return stored
			? (JSON.parse(stored) as typeof DEFAULT_LOCAL_SERVER_DATA)
			: DEFAULT_LOCAL_SERVER_DATA;
	} catch {
		return DEFAULT_LOCAL_SERVER_DATA;
	}
};

/** Returns how this browser last connected to the local server */
export const getLocalServerData = () => parseLocalServerData(readStorage());

const listeners = new Set<() => void>();

const subscribe = (listener: () => void) => {
	listeners.add(listener);
	// Browsers only fire this in the other tabs, not in the one that saved.
	window.addEventListener("storage", listener);
	return () => {
		listeners.delete(listener);
		window.removeEventListener("storage", listener);
	};
};

/** Like getLocalServerData, but follows changes saved anywhere else on the page */
export const useLocalServerData = () => {
	const stored = useSyncExternalStore(subscribe, readStorage);
	return useMemo(() => parseLocalServerData(stored), [stored]);
};

interface Props {
	onSave?: () => void;
}

const LocalServerConfig = ({ onSave }: Props) => {
	const formId = useId();
	const form = useForm<Schema>({
		values: useLocalServerData(),
		resolver: zodResolver(Schema),
	});

	const onSubmit = (data: Schema) => {
		localStorage.setItem(STORAGE_KEY, JSON.stringify(data));
		for (const listener of listeners) listener();
		onSave?.();
	};

	return (
		<Accordion collapsible type="single">
			<AccordionItem value="connectionSettings">
				<AccordionTrigger
					className={cn(
						buttonVariants({ variant: "ghost" }),
						"hover:no-underline px-1 mb-2 active:hover:transform-none",
					)}
				>
					<div className="flex flex-row items-center gap-2 justify-between w-full">
						<div className="flex flex-row gap-2 items-center">
							<Settings className="h-4 w-4" />
							<span className="dark:hover:text-white">Connection settings</span>
						</div>
					</div>
				</AccordionTrigger>

				<AccordionContent className="px-1 flex flex-col gap-2">
					<Form {...form}>
						<form
							id={formId}
							onSubmit={form.handleSubmit(onSubmit)}
							className="w-full grid grid-cols-2 gap-4"
						>
							<FormField
								control={form.control}
								name="port"
								render={({ field }) => (
									<FormItem>
										<FormLabel>Port</FormLabel>
										<FormControl>
											<Input
												{...field}
												onChange={(e) => {
													const value = e.target.value;
													if (value === "") {
														field.onChange(1);
													} else {
														const number = Number.parseInt(value, 10);
														if (!Number.isNaN(number)) {
															field.onChange(number);
														}
													}
												}}
											/>
										</FormControl>

										<FormMessage />
									</FormItem>
								)}
							/>

							<FormField
								control={form.control}
								name="username"
								render={({ field }) => (
									<FormItem>
										<FormLabel>Username</FormLabel>
										<FormControl>
											<Input placeholder="root" {...field} />
										</FormControl>

										<FormMessage />
									</FormItem>
								)}
							/>
						</form>
					</Form>

					<Button
						form={formId}
						type="submit"
						className="ml-auto"
						disabled={!form.formState.isDirty}
					>
						Save
					</Button>
				</AccordionContent>
			</AccordionItem>
		</Accordion>
	);
};

export default LocalServerConfig;
