import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

/**
 * Shows the update notice that the pi-docker wrapper found on the host.
 * The wrapper passes it in PI_DOCKER_NOTICE; this code makes no request.
 */
export default function (pi: ExtensionAPI): void {
	pi.on("session_start", async (event, ctx) => {
		// Show the notice once, when pi starts with a terminal
		const notice: string | undefined = process.env.PI_DOCKER_NOTICE;
		if (event.reason !== "startup" || !ctx.hasUI || !notice) return;
		ctx.ui.notify(notice, "warning");
		ctx.ui.setStatus("pi-docker-update", "update available: pi-docker --update");
	});
}
