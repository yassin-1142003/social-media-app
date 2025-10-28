import http from 'http';
import { Server as IOServer } from 'socket.io';
import { io as ioc, Socket } from 'socket.io-client';
import { app } from '../src/app';
import { setupPresence } from '../src/sockets';
import { signAccessToken } from '../src/utils/tokens';

function waitFor<T = any>(emitter: Socket, event: string, timeout = 2000): Promise<T> {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('Timeout waiting for ' + event)), timeout);
    emitter.once(event, (data: any) => {
      clearTimeout(t);
      resolve(data);
    });
  });
}

describe('Realtime presence & typing', () => {
  let server: http.Server;
  let io: IOServer;
  let port: number;

  beforeAll((done) => {
    server = http.createServer(app);
    io = new IOServer(server, { cors: { origin: '*', credentials: true } });
    setupPresence(io);
    server.listen(() => {
      // @ts-ignore
      port = (server.address().port as number) || 0;
      done();
    });
  });

  afterAll((done) => {
    io.close();
    server.close(done);
  });

  it('emits online/offline and typing', async () => {
    const u1Token = signAccessToken({ id: 'u1', role: 'user', email: 'u1@test.com' });
    const u2Token = signAccessToken({ id: 'u2', role: 'user', email: 'u2@test.com' });

    const c1 = ioc(`http://localhost:${port}`, { auth: { token: u1Token }, transports: ['websocket'] });
    const c2 = ioc(`http://localhost:${port}`, { auth: { token: u2Token }, transports: ['websocket'] });

    const online1 = await waitFor<{ userId: string }>(c1 as any, 'user:online');
    const online2 = await waitFor<{ userId: string }>(c2 as any, 'user:online');
    expect([online1.userId, online2.userId]).toEqual(expect.arrayContaining(['u1', 'u2']));

    // typing from u1 to u2
    c1.emit('typing:start', { toUserId: 'u2' });
    const typing = await waitFor<{ fromUserId: string; toUserId: string; typing: boolean }>(c2 as any, 'typing');
    expect(typing).toMatchObject({ fromUserId: 'u1', toUserId: 'u2', typing: true });

    // stop typing
    c1.emit('typing:stop', { toUserId: 'u2' });
    const typingStop = await waitFor<{ fromUserId: string; toUserId: string; typing: boolean }>(c2 as any, 'typing');
    expect(typingStop).toMatchObject({ fromUserId: 'u1', toUserId: 'u2', typing: false });

    c1.disconnect();
    c2.disconnect();
  });
});
