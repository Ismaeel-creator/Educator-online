import { server } from '../src/server.js';

export default function handler(req, res) {
  server.emit('request', req, res);
}
