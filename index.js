// Vercel entry point: hands every request to the existing Node http server.
import { server } from '../src/server.js';

export default function handler(req, res) {
  server.emit('request', req, res);
}
