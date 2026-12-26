import type { NextApiRequest, NextApiResponse } from "next";

// TEMPORARY stub: does the catch-all function load/run at all on Vercel?
export default function handler(req: NextApiRequest, res: NextApiResponse) {
	res.status(200).json({
		stub: true,
		url: req.url,
		query: req.query,
		method: req.method,
	});
}
