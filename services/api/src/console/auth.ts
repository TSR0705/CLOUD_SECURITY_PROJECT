/**
 * Customer console authentication (P40, ADR 0011).
 *
 * Customer access tokens are EdDSA JWTs like the operator dashboard's, but with their own
 * audience (`sug-console`) and the fixed role claim `customer`. The dashboard verifier accepts
 * only audience `sug-dashboard` and roles admin/analyst/auditor, so a customer token can never
 * open an operator route, and a staff token can never open a console route.
 */
import type { FastifyReply, FastifyRequest, preHandlerHookHandler } from 'fastify';
import { jose, JWT_ISSUER, ACCESS_TOKEN_EXPIRATION_SECONDS } from '../auth/jwt.js';
import { createProblemDetails, ErrorTypes } from '../errors/problem.js';

export const CONSOLE_AUDIENCE = 'sug-console';

export interface ConsoleUser {
  id: string;
  email: string;
}

declare module 'fastify' {
  interface FastifyRequest {
    consoleUser?: ConsoleUser | undefined;
  }
}

export async function createConsoleToken(
  user: ConsoleUser,
  privateKeyPem: string,
  expiresInSeconds = ACCESS_TOKEN_EXPIRATION_SECONDS,
): Promise<string> {
  const key = await jose.importPKCS8(privateKeyPem, 'EdDSA');
  return new jose.SignJWT({ role: 'customer', email: user.email })
    .setProtectedHeader({ alg: 'EdDSA', typ: 'JWT' })
    .setIssuer(JWT_ISSUER)
    .setAudience(CONSOLE_AUDIENCE)
    .setSubject(user.id)
    .setIssuedAt()
    .setExpirationTime(`${expiresInSeconds}s`)
    .sign(key);
}

export async function verifyConsoleToken(
  token: string,
  publicKeyPem: string,
): Promise<ConsoleUser> {
  const header = jose.decodeProtectedHeader(token);
  if (header.alg !== 'EdDSA' || (header.typ && header.typ !== 'JWT')) {
    throw new Error('unexpected token header');
  }
  const key = await jose.importSPKI(publicKeyPem, 'EdDSA');
  const { payload } = await jose.jwtVerify(token, key, {
    issuer: JWT_ISSUER,
    audience: CONSOLE_AUDIENCE,
    algorithms: ['EdDSA'],
  });
  if (
    payload.role !== 'customer' ||
    typeof payload.sub !== 'string' ||
    typeof payload.email !== 'string'
  ) {
    throw new Error('not a customer token');
  }
  return { id: payload.sub, email: payload.email };
}

export function createConsoleAuthHook(publicKeyPem: string): preHandlerHookHandler {
  return async function authenticateCustomer(request: FastifyRequest, reply: FastifyReply) {
    const header = request.headers.authorization;
    const deny = () => {
      reply.header('WWW-Authenticate', 'Bearer error="invalid_token"');
      return reply
        .status(401)
        .send(
          createProblemDetails(
            request,
            401,
            'Unauthorized',
            'Authentication required',
            ErrorTypes.UNAUTHORIZED,
          ),
        );
    };
    if (typeof header !== 'string' || header.includes(',') || !/^bearer /i.test(header.trim())) {
      return deny();
    }
    try {
      request.consoleUser = await verifyConsoleToken(header.trim().slice(7).trim(), publicKeyPem);
    } catch {
      return deny();
    }
  };
}
