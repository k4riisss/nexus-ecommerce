import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import test from 'node:test';
import { createApplication } from './app';
import { OtpRedisClient, RedisOtpStore } from './infrastructure/cache/RedisOtpStore';

async function withUserServer<T>(run: (baseUrl: string) => Promise<T>): Promise<T> {
  process.env.NODE_ENV = 'test';
  process.env.USE_IN_MEMORY_DB = 'true';
  const server = createApplication().listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server.once('listening', resolve));
  const address = server.address();
  assert.ok(address && typeof address !== 'string');

  try {
    return await run(`http://127.0.0.1:${address.port}`);
  } finally {
    await new Promise<void>((resolve, reject) =>
      server.close((error) => (error ? reject(error) : resolve())),
    );
  }
}

test('POST /api/v1/auth/send-otp: Validates input email', async () => {
  await withUserServer(async (baseUrl) => {
    // 1. Empty email
    const emptyRes = await fetch(`${baseUrl}/api/v1/auth/send-otp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: '' }),
    });
    assert.equal(emptyRes.status, 400);
    const emptyJson = (await emptyRes.json()) as any;
    assert.equal(emptyJson.success, false);
    assert.match(emptyJson.error, /Email không được để trống/);

    // 2. Invalid format
    const invalidRes = await fetch(`${baseUrl}/api/v1/auth/send-otp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'not-an-email' }),
    });
    assert.equal(invalidRes.status, 400);
    const invalidJson = (await invalidRes.json()) as any;
    assert.equal(invalidJson.success, false);
    assert.match(invalidJson.error, /Định dạng email không hợp lệ/);
  });
});

test('POST /api/v1/auth/send-otp: Enforces 60s cooldown and security rate limits (429)', async () => {
  await withUserServer(async (baseUrl) => {
    const rateLimitEmail = 'ratelimit.test@nexus.vn';

    // 1. First send: Must succeed (200 OK)
    const firstRes = await fetch(`${baseUrl}/api/v1/auth/send-otp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: rateLimitEmail }),
    });
    assert.equal(firstRes.status, 200);

    // 2. Immediate second send: Must trigger 60s Cooldown (429 Too Many Requests)
    const secondRes = await fetch(`${baseUrl}/api/v1/auth/send-otp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: rateLimitEmail }),
    });
    assert.equal(secondRes.status, 429, 'Phải trả về 429 khi spam gửi OTP liên tiếp');
    const secondJson = (await secondRes.json()) as any;
    assert.equal(secondJson.success, false);
    assert.match(secondJson.error, /Vui lòng đợi \d+ giây/);
    assert.ok(secondRes.headers.get('retry-after'), 'Phải có header Retry-After');
  });
});

test('POST /api/v1/auth/register creates a buyer without requesting OTP, then allows login', async () => {
  await withUserServer(async (baseUrl) => {
    const account = {
      email: 'direct.buyer@nexus.vn',
      fullName: 'Direct Buyer',
      phone: '0934567890',
      password: 'Password123!',
      role: 'ADMIN',
    };
    const post = (path: string, body: object) =>
      fetch(`${baseUrl}/api/v1/auth/${path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });

    const registered = await post('register', account);
    assert.equal(registered.status, 201);
    const payload = (await registered.json()) as { data: { email: string; role: string } };
    assert.equal(payload.data.email, account.email);
    assert.equal(payload.data.role, 'BUYER');

    const login = await post('login', { email: account.email, password: account.password });
    assert.equal(login.status, 200);

    const duplicate = await post('register', account);
    assert.equal(duplicate.status, 409);
  });
});

test('RedisOtpStore consumes the legacy OTP after five incorrect attempts', async () => {
  const store = new RedisOtpStore();
  const email = 'bruteforce.test@nexus.vn';
  await store.saveOtp(email, '123456');
  for (let attempt = 0; attempt < 5; attempt += 1) {
    assert.equal(await store.verifyOtp(email, '000000', 5, false), false);
  }
  assert.equal(await store.verifyOtp(email, '123456', 5, false), false);
});

function createMockRedisClient(options?: {
  connectDelayMs?: number;
  failInitialConnect?: boolean;
}) {
  const emitter = new EventEmitter();
  const data = new Map<string, string>();
  let connected = false;

  const client: OtpRedisClient & {
    data: Map<string, string>;
    simulateReady: () => void;
  } = {
    data,
    get status() {
      return connected ? 'ready' : 'wait';
    },
    on(event: string, listener: (...args: any[]) => void) {
      return emitter.on(event, listener);
    },
    simulateReady() {
      connected = true;
      emitter.emit('ready');
    },
    async connect() {
      if (options?.connectDelayMs) {
        await new Promise((resolve) => setTimeout(resolve, options.connectDelayMs));
      }
      if (options?.failInitialConnect) {
        throw new Error('Redis temporarily unavailable');
      }
      connected = true;
      emitter.emit('ready');
    },
    disconnect() {
      connected = false;
      emitter.emit('end');
    },
    async ttl(key: string) {
      return data.has(key) ? 60 : -2;
    },
    async set(key: string, value: string) {
      if (!connected) throw new Error('Redis disconnected');
      data.set(key, value);
      return 'OK';
    },
    async get(key: string) {
      if (!connected) throw new Error('Redis disconnected');
      return data.get(key) ?? null;
    },
    async incr(key: string) {
      if (!connected) throw new Error('Redis disconnected');
      const next = Number(data.get(key) || '0') + 1;
      data.set(key, String(next));
      return next;
    },
    async expire() {
      return 1;
    },
    async del(key: string) {
      return data.delete(key) ? 1 : 0;
    },
  };

  return client;
}

test('RedisOtpStore: Awaits in-flight lazy connect so first OTP is persisted and verified on 1st attempt', async () => {
  const mockRedis = createMockRedisClient({ connectDelayMs: 30 });
  const store = new RedisOtpStore({
    enableRedisInTest: true,
    createClient: () => mockRedis,
  });

  try {
    await store.saveOtp('first.race@nexus.vn', '654321', 300);
    assert.equal(
      mockRedis.data.get('otp:register:first.race@nexus.vn'),
      '654321',
      'Lần gửi OTP đầu tiên phải đợi connect() xong và ghi được vào Redis',
    );
    assert.equal(await store.verifyAndConsumeOtp('first.race@nexus.vn', '654321'), true);
    assert.equal(await store.verifyAndConsumeOtp('first.race@nexus.vn', '654321'), false);
  } finally {
    store.close();
  }
});

test('RedisOtpStore: Falls back to RAM when OTP was saved offline and Redis reconnects before verify', async () => {
  const mockRedis = createMockRedisClient({ failInitialConnect: true });
  const store = new RedisOtpStore({
    enableRedisInTest: true,
    createClient: () => mockRedis,
  });

  try {
    // 1. Khi gửi OTP lần 1, Redis đang chết -> lưu vào RAM fallback
    await store.saveOtp('recover.race@nexus.vn', '112233', 300);
    assert.equal(mockRedis.data.has('otp:register:recover.race@nexus.vn'), false);

    // 2. Trước khi user nhập OTP, Redis kết nối lại thành công -> get(key) trên Redis trả null
    mockRedis.simulateReady();

    // 3. Xác thực lần 1 vẫn phải fallback xuống RAM tìm đúng mã hợp lệ (và tiêu thụ 1 lần)
    assert.equal(await store.verifyAndConsumeOtp('recover.race@nexus.vn', '112233'), true);
    assert.equal(await store.verifyAndConsumeOtp('recover.race@nexus.vn', '112233'), false);
  } finally {
    store.close();
  }
});

test('RedisOtpStore: Rejects RAM replay after Redis authoritative OTP expires or is consumed elsewhere', async () => {
  const mockRedis = createMockRedisClient();
  const store = new RedisOtpStore({
    enableRedisInTest: true,
    createClient: () => mockRedis,
  });

  try {
    await store.saveOtp('shared.redis@nexus.vn', '889900', 300);
    assert.equal(mockRedis.data.get('otp:register:shared.redis@nexus.vn'), '889900');

    // Giả lập OTP hết hạn hoặc đã bị instance khác tiêu thụ trên Redis
    mockRedis.data.delete('otp:register:shared.redis@nexus.vn');

    assert.equal(
      await store.verifyAndConsumeOtp('shared.redis@nexus.vn', '889900'),
      false,
      'Không được dùng lại bản RAM cũ nếu Redis đã lưu thành công trước đó và nay key đã bị xóa',
    );
  } finally {
    store.close();
  }
});
