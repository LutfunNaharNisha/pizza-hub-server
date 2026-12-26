// TEMPORARY stub: does the catch-all function load/run at all on Vercel?
export default function handler(req: any, res: any) {
	res.status(200).json({
		stub: true,
		url: req.url,
		query: req.query,
		method: req.method,
	});
}
