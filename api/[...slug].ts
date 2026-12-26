import app from "../src/app";

// TEMPORARY diag: import the app but do not delegate to it.
export default function handler(req: any, res: any) {
	res.status(200).json({
		stub: true,
		hasApp: typeof app === "function",
		url: req.url,
	});
}
