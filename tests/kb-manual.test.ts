import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, verify } from 'node:crypto';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { createAuthenticatedMcpHandler } from '../src/mcp.ts';
import { buildKbManualCommand } from '../src/kb-manual.ts';
import { DriveWorkerService } from '../src/service.ts';
import { FakeDrive, FakeStore } from './fakes.ts';
import { deriveKbRoundOrigin, REQUEST_COMMAND } from '../src/kb-round-origin.ts';
import { canonical } from '../src/output.ts';
const signal = { issued_at: 1794870001, account_ref: 'a'.repeat(64) };
test('KB templates preserve business data and never interpolate user text into shell', () => {
  const args = {job_id:'KB-MANUAL-TEST',request:{operation:'execute',...signal,orders:[{action:'buy',symbol:'005930',quantity:2,limit_krw:10000}]}};
  const command = buildKbManualCommand(args);
  assert.equal(command.command,REQUEST_COMMAND);
  assert.deepEqual(JSON.parse(command.stdin), { ...signal, orders: args.request.orders });
  assert.equal(command.target_server, command.env.KBSEC_DRIVEWORKER_TARGET);
  assert.throws(()=>buildKbManualCommand({...args,command:'arbitrary'}));
  assert.throws(()=>buildKbManualCommand({...args,request:{operation:'read',tr:'IVU10140;id',fields:{}}}));
  assert.throws(()=>buildKbManualCommand({...args,existing_cycle:{cycle_key:'old',cycle_seq:1}}));
  assert.throws(()=>buildKbManualCommand({...args,request:{...args.request,execution_context:{schema:'old'}}}));
  assert.throws(()=>buildKbManualCommand({...args,target_server:'AUTO'}));
  assert.throws(()=>buildKbManualCommand({...args,request:{operation:'publication-test',orders:[]}}));
  for(const request of [{operation:'signal-snapshot',...signal},{operation:'record-hold',...signal},{operation:'snapshot'},{operation:'read',tr:'IVU10140',fields:{shrt_cd:'005930'},offset:2},{operation:'broker-day',day:'20261117'},{operation:'order',order_id:'a'.repeat(24)}]) {
    assert.ok(buildKbManualCommand({job_id:'KB-MANUAL-TEST',request}).command.startsWith('python3 -B '));
  }
});

function requestFixture() {
  const store=new FakeStore(), drive=new FakeDrive();
  store.bindings.set('a',{accountId:'a',manualFolderId:'manual',commandsFolderId:'commands',resultsFolderId:'results'});
  for(const id of ['manual','commands','results']) drive.folder(id);
  const origin=deriveKbRoundOrigin({secret:'fixture-only-key-material-0123456789',resource:'https://fixture.invalid/mcp'});
  const principal={accountId:'a',clientId:'client',grantId:'grant',scopes:new Set<'manual:publish'>(['manual:publish'])};
  const service=new DriveWorkerService({store,driveForAccount:async()=>drive,cursorKey:new Uint8Array(32).fill(8),assertActiveGrant:async()=>{},kbRoundOrigin:origin});
  const args={job_id:'KB-MANUAL-INDEPENDENT',request:{operation:'execute',...signal,orders:[{action:'buy',symbol:'005930',quantity:2,limit_krw:10000}]}};
  return {store,drive,origin,principal,service,args};
}

test('manual execute binds only the exact request, without a cycle or review payload',()=>{
  const {args}=requestFixture();
  const command=buildKbManualCommand(args);
  assert.deepEqual(JSON.parse(command.env.KBSEC_REQUEST_BINDING!),{
    schema:'kbsec-manual-request-v2',job_id:args.job_id,account_ref:signal.account_ref,
    stdin_sha256:createHash('sha256').update(command.stdin).digest('hex')
  });
  assert.equal(command.env.KBSEC_ORDER_FORMAT,'order_terms_v1');
  assert.deepEqual(Object.keys(command.env).sort(),['KBSEC_DRIVEWORKER_TARGET','KBSEC_ORDER_FORMAT','KBSEC_REQUEST_BINDING']);
  assert.equal(command.timeout_ms,120000);
  assert.ok(!command.stdin.includes('cycle'));
});

test('signed publication is manual, duplicate-safe, and verifies against the preserved trust key',async()=>{
  const {drive,origin,principal,service,args}=requestFixture();
  const results=await Promise.all([service.publishKbManual(principal,args),service.publishKbManual(principal,args)]);
  assert.equal(results[0]!.command_file_id,results[1]!.command_file_id);
  assert.deepEqual(drive.writes,['manual']);
  assert.equal(results[0]!.execution_status,'AWAITING_MANUAL');
  assert.equal(results[0]!.execution_observed,false);
  const body=JSON.parse(new TextDecoder().decode(drive.files.get(results[0]!.command_file_id)!.bytes));
  const {KBSEC_REQUEST_ORIGIN:signature,...env}=body.env;
  const statement=canonical({schema:'kb-manual-publication-origin-v2',file_id:results[0]!.command_file_id,
    commands_folder_id:'commands',route:'manual',payload:{...body,env}});
  assert.equal(verify(null,Buffer.from(statement),origin.publicKeyPem,Buffer.from(signature,'base64url')),true);
  for(const wrong of [statement.replace('reserved-1','other-file'),statement.replace('commands','wrong-folder'),statement.replace('10000','10001')]) {
    assert.equal(verify(null,Buffer.from(wrong),origin.publicKeyPem,Buffer.from(signature,'base64url')),false);
  }
});

test('same economics in a fresh request are independent; altered retry cannot overwrite the original',async()=>{
  const {drive,principal,service,args}=requestFixture();
  const first=await service.publishKbManual(principal,args);
  const next=await service.publishKbManual(principal,{...args,job_id:'KB-MANUAL-NEXT'});
  assert.notEqual(first.command_file_id,next.command_file_id);
  await assert.rejects(service.publishKbManual(principal,{...args,request:{...args.request,orders:[{...args.request.orders[0],quantity:3}]}}),{code:'IDEMPOTENCY_CONFLICT'});
  assert.deepEqual(drive.writes,['manual','manual']);
});

test('immediately moved KB original keeps its exact signature and completes publication',async()=>{
  const {drive,origin,principal,service,args}=requestFixture();
  const create=drive.createJson.bind(drive),metadata=drive.getMetadata.bind(drive);
  drive.getMetadata=async id=>structuredClone(await metadata(id));
  let originalBytes:Uint8Array|null=null;
  drive.createJson=async(...input)=>{
    await create(...input);
    const file=drive.files.get(input[0])!;
    originalBytes=file.bytes.slice();
    file.meta.parents=['commands'];file.meta.version='2';
  };
  const publication=await service.publishKbManual(principal,args);
  assert.equal(publication.publication_status,'PUBLISHED');
  assert.equal(publication.execution_status,'SUBMITTED_UNCONFIRMED');
  assert.equal(publication.execution_observed,false);
  const file=drive.files.get(publication.command_file_id)!;
  assert.deepEqual(file.bytes,originalBytes);
  const body=JSON.parse(new TextDecoder().decode(file.bytes));
  const {KBSEC_REQUEST_ORIGIN:signature,...env}=body.env;
  const statement=canonical({schema:'kb-manual-publication-origin-v2',file_id:publication.command_file_id,
    commands_folder_id:'commands',route:'manual',payload:{...body,env}});
  assert.equal(verify(null,Buffer.from(statement),origin.publicKeyPem,Buffer.from(signature,'base64url')),true);
  assert.equal((await service.publishKbManual(principal,args)).command_file_id,publication.command_file_id);
  assert.deepEqual(drive.writes,['manual']);assert.equal(drive.reserved,1);
});

test('oversized KB execution bodies are rejected before any manual publication',async()=>{
  const {drive,principal,service,args}=requestFixture();
  const orders=Array.from({length:500},()=>({...args.request.orders[0]}));
  assert.ok(Buffer.byteLength(JSON.stringify({...signal,orders}),'utf8')>32768);
  await assert.rejects(service.publishKbManual(principal,{...args,request:{...args.request,orders}}),{code:'KB_REQUEST_TOO_LARGE'});
  assert.deepEqual(drive.writes,[]);
});

test('lost create response is recovered using the original file; missing signer publishes nothing',async()=>{
  const {drive,principal,service,args}=requestFixture();
  drive.loseResponseOnce=true;
  const reply=await service.publishKbManual(principal,args);
  assert.equal(reply.publication_status,'PUBLISHED');
  assert.deepEqual(drive.writes,['manual']);
  const {kbRoundOrigin:_signer,...withoutSigner}=service.deps;
  const noSigner=new DriveWorkerService(withoutSigner);
  await assert.rejects(noSigner.publishKbManual(principal,{...args,job_id:'KB-MANUAL-NOSIGNER'}),{code:'KB_ROUND_ORIGIN_NOT_READY'});
  assert.deepEqual(drive.writes,['manual']);
});
test('KB tool negotiates through MCP, publishes only manually, deduplicates and enforces grants', async () => {
  const store = new FakeStore(), drive = new FakeDrive();
  store.bindings.set('a',{accountId:'a',manualFolderId:'manual',commandsFolderId:'commands',resultsFolderId:'results'});
  for(const id of ['manual','commands','results'])drive.folder(id);
  let active=true;
  const principal={accountId:'a',clientId:'client',grantId:'grant',scopes:new Set<'manual:publish'>(['manual:publish'])};
  const service = new DriveWorkerService({store,driveForAccount:async()=>drive,cursorKey:new Uint8Array(32).fill(8),assertActiveGrant:async()=>{if(!active)throw Error('revoked');}});
  const handler=createAuthenticatedMcpHandler(service,principal);
  const client=new Client({name:'kb-test',version:'1.0.0'},{versionNegotiation:{mode:'auto'}});
  try{
    await client.connect(new StreamableHTTPClientTransport(new URL('https://fixture.invalid/mcp'),{fetch:(url,init)=>handler.fetch(new Request(url,init))}));
    const args={job_id:'KB-MANUAL-TEST',request:{operation:'publication-test'}};
    const call=()=>client.callTool({name:'publish_kb_manual_request',arguments:args});
    const replies=await Promise.all([call(),call()]);
    for(const r of replies)assert.notEqual(r.isError,true);
    assert.deepEqual(drive.writes,['manual']);
    const command=JSON.parse(new TextDecoder().decode(drive.files.get('reserved-1')!.bytes));
    assert.equal(command.command,"python3 -c 'print(\"KB_MANUAL_PUBLICATION_TEST_ONLY\")'");
    assert.equal(command.schema,'drive-worker-command-v1');
    const conflict=await client.callTool({name:'publish_kb_manual_request',arguments:{...args,request:{operation:'snapshot'}}});
    assert.equal(conflict.isError,true);
    active=false;
    assert.equal((await call()).isError,true);
    assert.equal(drive.writes.length,1);
  }finally{await client.close();await handler.close();}
});
