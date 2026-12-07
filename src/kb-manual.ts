import * as z from 'zod/v4';
import { createHash } from 'node:crypto';
import { REQUEST_COMMAND } from './kb-round-origin.ts';
import { fail } from './errors.ts';
const symbol = z.string().regex(/^[0-9]{6}$/);
const signal = { issued_at: z.number().int().positive(), account_ref: z.string().regex(/^[a-f0-9]{64}$/) };
const executionContext = z.strictObject({
  order_routes: z.record(symbol, z.enum(['S', 'K', 'N']))
    .refine(routes => Object.keys(routes).length > 0, 'At least one explicit order route is required')
});
const order = z.discriminatedUnion('action', [
  z.strictObject({ action: z.literal('buy'), symbol, quantity: z.number().int().positive().max(9999999999), limit_krw: z.number().int().positive().max(999999999) }),
  z.strictObject({ action: z.literal('sell'), symbol, quantity: z.number().int().positive().max(9999999999), limit_krw: z.number().int().positive().max(999999999) }),
  z.strictObject({ action: z.literal('cancel'), symbol, broker_order_no: z.string().regex(/^[0-9]{1,10}$/) })
]);
export const kbManualSchema = z.strictObject({
  job_id: z.string().min(1).max(160).regex(/^[A-Za-z0-9._:-]*MANUAL[A-Za-z0-9._:-]*$/),
  target_server: z.enum(['Galaxy-Tab-S11-Ultra', 'Galaxy-S25']).default('Galaxy-Tab-S11-Ultra'),
  request: z.discriminatedUnion('operation', [
    z.strictObject({ operation: z.literal('signal-snapshot'), ...signal, candidate_symbols: z.array(symbol).max(5).optional() }),
    z.strictObject({ operation: z.literal('snapshot') }),
    z.strictObject({ operation: z.literal('read'), tr: z.string().regex(/^[A-Z][A-Z0-9]{3,15}$/), fields: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])), offset: z.number().int().nonnegative().optional() }),
    z.strictObject({ operation: z.literal('execute'), ...signal, orders: z.array(order).min(1), execution_context: executionContext.optional() }),
    z.strictObject({ operation: z.literal('record-hold'), ...signal }),
    z.strictObject({ operation: z.literal('broker-day'), day: z.string().regex(/^[0-9]{8}$/) }),
    z.strictObject({ operation: z.literal('order'), order_id: z.string().regex(/^[a-f0-9]{24}$/) }),
    z.strictObject({ operation: z.literal('publication-test') })
  ])
});
export function buildKbManualCommand(input: unknown) {
  const args = kbManualSchema.parse(input);
  const { operation, ...fields } = args.request;
  let command = 'python3 -B /data/data/com.termux/files/home/.local/share/kbsec-bridge/kbsec_ai.py ' + operation;
  let payload: unknown = fields;
  if (args.request.operation === 'execute') {
    const request = args.request;
    const routes = request.execution_context?.order_routes;
    for (const routedSymbol of Object.keys(routes ?? {})) {
      const matching = request.orders.filter(item => item.symbol === routedSymbol);
      if (!matching.length) fail('KB_ORDER_ROUTE_SYMBOL_NOT_ORDERED');
      if (matching.some(item => item.action === 'cancel')) fail('KB_ORDER_ROUTE_FOR_CANCEL');
    }
    // Bind the selected venue in the exact signed order terms, never in an
    // unverified side channel. Omitted routes retain the bridge's SOR default.
    payload = { issued_at: request.issued_at, account_ref: request.account_ref,
      orders: request.orders.map(item => routes?.[item.symbol] === undefined
        ? item : { ...item, order_route: routes[item.symbol] }) };
  }
  if (args.request.operation === 'read') {
    command += ' ' + args.request.tr + ' --offset ' + (args.request.offset ?? 0);
    payload = args.request.fields;
  }
  if (args.request.operation === 'broker-day') command += ' ' + args.request.day;
  if (args.request.operation === 'order') command += ' ' + args.request.order_id;
  if (operation === 'publication-test') {
    command = "python3 -c 'print(\"KB_MANUAL_PUBLICATION_TEST_ONLY\")'";
    payload = {};
  }
  const stdin = JSON.stringify(payload);
  if (operation === 'execute' && Buffer.byteLength(stdin, 'utf8') > 32768) fail('KB_REQUEST_TOO_LARGE');
  const env: Record<string,string> = { KBSEC_DRIVEWORKER_TARGET: args.target_server };
  if (args.request.operation === 'execute') {
    env.KBSEC_ORDER_FORMAT = 'order_terms_v1';
    command = REQUEST_COMMAND;
    env.KBSEC_REQUEST_BINDING = JSON.stringify({schema:'kbsec-manual-request-v2',
      job_id:args.job_id,account_ref:args.request.account_ref,
      stdin_sha256:createHash('sha256').update(stdin,'utf8').digest('hex')});
  }
  return {job_id:args.job_id, command, cwd:'/data/data/com.termux/files/home',
    timeout_ms:120000,target_server:args.target_server,env,stdin};
}
