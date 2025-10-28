import { Request, Response } from 'express';
import { authenticator } from 'otplib';
import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import { User } from '../models/User';
import { RefreshToken } from '../models/RefreshToken';
import { signAccessToken, signRefreshToken, generateJti, verifyRefreshToken } from '../utils/tokens';
import { hashPassword, comparePassword } from '../utils/passwords';
import { sendEmail } from '../services/email';
import { env } from '../config/env';
import { parseDurationToMs, addMs } from '../utils/time';

function genBackupCodes(n = 10) {
  const codes: string[] = [];
  for (let i = 0; i < n; i++) {
    codes.push(crypto.randomBytes(5).toString('hex')); // 10 chars hex
  }
  return codes;
}

export async function register(req: Request, res: Response) {
  const { email, password, name } = req.body;
  const exists = await User.findOne({ email });
  if (exists) return res.status(409).json({ error: 'Email already registered' });
  const passwordHash = await hashPassword(password);
  const tokenPlain = crypto.randomBytes(24).toString('hex');
  const tokenHash = await bcrypt.hash(tokenPlain, 10);
  const user = await User.create({
    email,
    passwordHash,
    name,
    emailVerified: false,
    emailVerifyToken: tokenHash,
    emailVerifyExpires: addMs(new Date(), 1000 * 60 * 60 * 24)
  });
  const verifyUrl = `${env.clientUrl}/verify-email?token=${tokenPlain}`;
  await sendEmail({ to: email, subject: 'Verify your email', template: 'verify-email', context: { verifyUrl }, tags: ['signup'] });
  return res.status(201).json({ status: 'verify_email_sent' });
}

export async function login(req: Request, res: Response) {
  const { email, password, totp, backupCode, emailCode } = req.body;
  const user = await User.findOne({ email });
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });
  const ok = await comparePassword(password, user.passwordHash);
  if (!ok) return res.status(401).json({ error: 'Invalid credentials' });

  if (!user.emailVerified) {
    return res.status(401).json({ error: 'Email not verified', need_verification: true });
  }

  // 2FA checks: accept either TOTP/backup (if enabled) or email code (if enabled)
  if (user.is2FAEnabled || user.email2FAEnabled) {
    let verified = false;
    if (user.is2FAEnabled) {
      if (totp && user.totpSecret) {
        verified = authenticator.verify({ token: totp, secret: user.totpSecret });
      } else if (backupCode && user.backupCodes?.length) {
        for (const hash of user.backupCodes) {
          if (await bcrypt.compare(backupCode, hash)) {
            verified = true;
            // consume code
            user.backupCodes = user.backupCodes.filter((h) => h !== hash);
            await user.save();
            break;
          }
        }
      }
    }
    if (!verified && user.email2FAEnabled) {
      if (emailCode && user.email2FACodeHash && user.email2FAExpires && user.email2FAExpires > new Date()) {
        const okc = await bcrypt.compare(emailCode, user.email2FACodeHash);
        if (okc) {
          verified = true;
          user.email2FACodeHash = undefined;
          user.email2FAExpires = undefined;
          await user.save();
        }
      }
      if (!verified) {
        // generate and send a fresh code
        const code = (Math.floor(100000 + Math.random() * 900000)).toString();
        user.email2FACodeHash = await bcrypt.hash(code, 10);
        user.email2FAExpires = addMs(new Date(), 1000 * 60 * 10);
        await user.save();
        await sendEmail({ to: user.email, subject: 'Your verification code', template: 'email-2fa-code', context: { code }, tags: ['2fa', 'login'] });
        return res.status(401).json({ error: '2FA required', code_sent: true });
      }
    }
  }

  const jti = generateJti();
  const accessToken = signAccessToken({ id: user.id, role: user.role, email: user.email });
  const refreshToken = signRefreshToken({ id: user.id, role: user.role, email: user.email }, jti);
  const hashedToken = await bcrypt.hash(refreshToken, 10);
  const expiresAt = addMs(new Date(), parseDurationToMs(env.jwtRefreshExpiresIn));
  await RefreshToken.create({ user: user._id, jti, hashedToken, expiresAt, revoked: false });
  return res.json({ user: { id: user.id, email: user.email, name: user.name }, tokens: { accessToken, refreshToken } });
}

export async function refresh(req: Request, res: Response) {
  const { refreshToken } = req.body as { refreshToken: string };
  let payload: any;
  try {
    payload = verifyRefreshToken(refreshToken);
  } catch (e) {
    return res.status(401).json({ error: 'Invalid refresh token' });
  }
  const record = await RefreshToken.findOne({ user: payload.sub, jti: payload.jti });
  if (!record || record.revoked) return res.status(401).json({ error: 'Invalid refresh token' });
  const match = await bcrypt.compare(refreshToken, record.hashedToken);
  if (!match) return res.status(401).json({ error: 'Invalid refresh token' });

  // rotate
  record.revoked = true;
  await record.save();

  const user = await User.findById(payload.sub);
  if (!user) return res.status(401).json({ error: 'Invalid refresh token' });

  const jti = generateJti();
  const newAccess = signAccessToken({ id: user.id, role: user.role, email: user.email });
  const newRefresh = signRefreshToken({ id: user.id, role: user.role, email: user.email }, jti);
  const hashedToken = await bcrypt.hash(newRefresh, 10);
  const expiresAt = addMs(new Date(), parseDurationToMs(env.jwtRefreshExpiresIn));
  await RefreshToken.create({ user: user._id, jti, hashedToken, expiresAt, revoked: false });

  return res.json({ tokens: { accessToken: newAccess, refreshToken: newRefresh } });
}

export async function logout(req: Request, res: Response) {
  const { refreshToken } = req.body as { refreshToken: string };
  try {
    const payload: any = verifyRefreshToken(refreshToken);
    const rec = await RefreshToken.findOne({ user: payload.sub, jti: payload.jti });
    if (rec) {
      rec.revoked = true;
      await rec.save();
    }
  } catch {}
  return res.json({ status: 'ok' });
}

export async function updatePassword(req: Request, res: Response) {
  const user = await User.findById(req.user!.id);
  if (!user) return res.status(404).json({ error: 'Not found' });
  const { oldPassword, newPassword } = req.body;
  const ok = await comparePassword(oldPassword, user.passwordHash);
  if (!ok) return res.status(400).json({ error: 'Old password incorrect' });
  user.passwordHash = await hashPassword(newPassword);
  await user.save();
  return res.json({ status: 'ok' });
}

export async function twoFASetup(req: Request, res: Response) {
  const user = await User.findById(req.user!.id);
  if (!user) return res.status(404).json({ error: 'Not found' });
  const secret = authenticator.generateSecret();
  user.totpSecret = secret;
  await user.save();
  const label = encodeURIComponent(`SocialApp:${user.email}`);
  const otpauth = authenticator.keyuri(label, 'SocialApp', secret);
  return res.json({ secret, otpauth });
}

export async function enable2FA(req: Request, res: Response) {
  const user = await User.findById(req.user!.id);
  if (!user || !user.totpSecret) return res.status(400).json({ error: 'Setup TOTP first' });
  const { code } = req.body;
  const ok = authenticator.verify({ token: code, secret: user.totpSecret });
  if (!ok) return res.status(400).json({ error: 'Invalid code' });
  user.is2FAEnabled = true;
  const plainCodes = genBackupCodes();
  user.backupCodes = await Promise.all(plainCodes.map((c) => bcrypt.hash(c, 10)));
  await user.save();
  return res.json({ backupCodes: plainCodes });
}

export async function disable2FA(req: Request, res: Response) {
  const user = await User.findById(req.user!.id);
  if (!user) return res.status(404).json({ error: 'Not found' });
  const { code, password } = req.body || {};
  let verified = false;
  if (password) {
    verified = await comparePassword(password, user.passwordHash);
  } else if (code && user.totpSecret) {
    verified = authenticator.verify({ token: code, secret: user.totpSecret });
  }
  if (!verified) return res.status(400).json({ error: 'Verification failed' });
  user.is2FAEnabled = false;
  user.totpSecret = undefined;
  user.backupCodes = [];
  await user.save();
  return res.json({ status: 'ok' });
}

export async function regenerateBackupCodes(req: Request, res: Response) {
  const user = await User.findById(req.user!.id);
  if (!user || !user.is2FAEnabled) return res.status(400).json({ error: '2FA not enabled' });
  const plain = genBackupCodes();
  user.backupCodes = await Promise.all(plain.map((c) => bcrypt.hash(c, 10)));
  await user.save();
  return res.json({ backupCodes: plain });
}

export async function requestEmailUpdate(req: Request, res: Response) {
  const user = await User.findById(req.user!.id);
  if (!user) return res.status(404).json({ error: 'Not found' });
  const { newEmail } = req.body as { newEmail: string };
  const exists = await User.findOne({ email: newEmail });
  if (exists) return res.status(409).json({ error: 'Email already used' });
  const tokenPlain = crypto.randomBytes(24).toString('hex');
  const tokenHash = await bcrypt.hash(tokenPlain, 10);
  user.emailChangeToken = tokenHash;
  user.emailChangeNewEmail = newEmail;
  user.emailChangeExpires = addMs(new Date(), 1000 * 60 * 60 * 24); // 24h
  await user.save();
  const verifyUrl = `${env.clientUrl}/verify-email?token=${tokenPlain}`;
  await sendEmail({ to: newEmail, subject: 'Verify your new email', template: 'verify-email', context: { verifyUrl }, tags: ['email-update'] });
  return res.json({ status: 'sent' });
}

export async function verifyEmailUpdate(req: Request, res: Response) {
  const tokenPlain = (req.query.token as string) || '';
  const users = await User.find({ emailChangeToken: { $exists: true }, emailChangeExpires: { $gt: new Date() } });
  for (const user of users) {
    if (user.emailChangeToken && (await bcrypt.compare(tokenPlain, user.emailChangeToken))) {
      if (!user.emailChangeNewEmail) return res.status(400).json({ error: 'Invalid request' });
      user.email = user.emailChangeNewEmail;
      user.emailVerified = true;
      user.emailChangeToken = undefined;
      user.emailChangeNewEmail = undefined;
      user.emailChangeExpires = undefined;
      await user.save();
      return res.json({ status: 'verified' });
    }
  }
  return res.status(400).json({ error: 'Invalid or expired token' });
}

export async function resendVerification(req: Request, res: Response) {
  const { email } = req.body as { email: string };
  const user = await User.findOne({ email });
  if (!user) return res.status(200).json({ status: 'sent' });
  if (user.emailVerified) return res.status(200).json({ status: 'already_verified' });
  const tokenPlain = crypto.randomBytes(24).toString('hex');
  user.emailVerifyToken = await bcrypt.hash(tokenPlain, 10);
  user.emailVerifyExpires = addMs(new Date(), 1000 * 60 * 60 * 24);
  await user.save();
  const verifyUrl = `${env.clientUrl}/verify-email?token=${tokenPlain}`;
  await sendEmail({ to: user.email, subject: 'Verify your email', template: 'verify-email', context: { verifyUrl }, tags: ['signup-resend'] });
  return res.json({ status: 'sent' });
}

export async function verifySignup(req: Request, res: Response) {
  const tokenPlain = (req.query.token as string) || '';
  const users = await User.find({ emailVerifyToken: { $exists: true }, emailVerifyExpires: { $gt: new Date() } });
  for (const user of users) {
    if (user.emailVerifyToken && (await bcrypt.compare(tokenPlain, user.emailVerifyToken))) {
      user.emailVerified = true;
      user.emailVerifyToken = undefined;
      user.emailVerifyExpires = undefined;
      await user.save();
      return res.json({ status: 'verified' });
    }
  }
  return res.status(400).json({ error: 'Invalid or expired token' });
}

export async function forgotPassword(req: Request, res: Response) {
  const { email } = req.body as { email: string };
  const user = await User.findOne({ email });
  if (user) {
    const tokenPlain = crypto.randomBytes(24).toString('hex');
    user.resetPasswordToken = await bcrypt.hash(tokenPlain, 10);
    user.resetPasswordExpires = addMs(new Date(), 1000 * 60 * 30); // 30m
    await user.save();
    const resetUrl = `${env.clientUrl}/reset-password?token=${tokenPlain}`;
    await sendEmail({ to: email, subject: 'Reset your password', template: 'password-reset', context: { resetUrl }, tags: ['password-reset'] });
  }
  return res.json({ status: 'sent' });
}

export async function resetPassword(req: Request, res: Response) {
  const { token, newPassword } = req.body as { token: string; newPassword: string };
  const users = await User.find({ resetPasswordToken: { $exists: true }, resetPasswordExpires: { $gt: new Date() } });
  for (const user of users) {
    if (user.resetPasswordToken && (await bcrypt.compare(token, user.resetPasswordToken))) {
      user.passwordHash = await hashPassword(newPassword);
      user.resetPasswordToken = undefined;
      user.resetPasswordExpires = undefined;
      await user.save();
      return res.json({ status: 'reset' });
    }
  }
  return res.status(400).json({ error: 'Invalid or expired token' });
}

export async function requestEmail2FASetup(req: Request, res: Response) {
  const user = await User.findById(req.user!.id);
  if (!user) return res.status(404).json({ error: 'Not found' });
  const code = (Math.floor(100000 + Math.random() * 900000)).toString();
  user.email2FACodeHash = await bcrypt.hash(code, 10);
  user.email2FAExpires = addMs(new Date(), 1000 * 60 * 10); // 10 minutes
  await user.save();
  await sendEmail({ to: user.email, subject: 'Your verification code', template: 'email-2fa-code', context: { code }, tags: ['2fa', 'email'] });
  return res.json({ status: 'sent' });
}

export async function enableEmail2FA(req: Request, res: Response) {
  const user = await User.findById(req.user!.id);
  if (!user) return res.status(404).json({ error: 'Not found' });
  const { code } = req.body as { code: string };
  if (!user.email2FACodeHash || !user.email2FAExpires || user.email2FAExpires <= new Date())
    return res.status(400).json({ error: 'Code expired' });
  const ok = await bcrypt.compare(code, user.email2FACodeHash);
  if (!ok) return res.status(400).json({ error: 'Invalid code' });
  user.email2FAEnabled = true;
  user.email2FACodeHash = undefined;
  user.email2FAExpires = undefined;
  await user.save();
  return res.json({ status: 'enabled' });
}

export async function disableEmail2FA(req: Request, res: Response) {
  const user = await User.findById(req.user!.id);
  if (!user) return res.status(404).json({ error: 'Not found' });
  const { code, password } = req.body as { code?: string; password?: string };
  let verified = false;
  if (password) verified = await comparePassword(password, user.passwordHash);
  else if (code && user.email2FACodeHash && user.email2FAExpires && user.email2FAExpires > new Date()) verified = await bcrypt.compare(code, user.email2FACodeHash);
  if (!verified) return res.status(400).json({ error: 'Verification failed' });
  user.email2FAEnabled = false;
  user.email2FACodeHash = undefined;
  user.email2FAExpires = undefined;
  await user.save();
  return res.json({ status: 'disabled' });
}
