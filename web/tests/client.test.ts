import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { HttpConclaveClient } from '../src/client/HttpConclaveClient.ts'
import { formatXmr } from '../src/client/types.ts'

const vault = 'a'.repeat(64), proposal = 'b'.repeat(64), csrf = 'c'.repeat(64)
const max = '18446744073709551615'
const summary = {
  vault_id: vault, name: null, network: 'mainnet', threshold_m: 2, total_n: 3,
  phase: {phase: 'joining'}, current_epoch: max, pending_actions: 0,
  balance_piconero: max, unlocked_balance_piconero: null,
  transport_status: 'offline', halted_pending_recovery: false,
}

function setup(t, ...responses) {
  const calls = []
  t.mock.method(globalThis, 'fetch', async (path, init) => {
    calls.push({path, ...init})
    init.signal?.throwIfAborted()
    const response = responses.shift()
    if (response instanceof Error) throw response
    return response instanceof Response ? response : Response.json(response)
  })
  return {client: new HttpConclaveClient(), calls}
}

test('bootstrap scrubs first, then uses independent CSRF for logout', async t => {
  const {client, calls} = setup(t, {csrf}, new Response(null, {status:204}))
  const events = []
  globalThis.location = new URL('http://localhost:7447/?a#token=' + vault)
  globalThis.history = { replaceState(_, __, url) { events.push([url,calls.length]) } }
  try {
    await client.bootstrap()
    await client.logout()
    assert.deepEqual(events, [['/?a', 0]])
    assert.equal(calls[0].path, '/api/session/bootstrap')
    assert.deepEqual(JSON.parse(calls[0].body), {token:vault})
    assert.equal(new Headers(calls[1].headers).get('X-Conclave-CSRF'), csrf)
    assert.equal(calls[1].path, '/api/session/logout')
    for (const call of calls) {
      const request = new Request('http://localhost:7447' + call.path, call)
      assert.equal(request.referrerPolicy, 'same-origin')
      assert.equal(request.referrer, '')
    }
  } finally {
    delete globalThis.location
    delete globalThis.history
  }
})

test('restores CSRF, round trips max epoch and never retries a failed approval', async t => {
  const {client,calls} = setup(t, {csrf}, {vaults:[summary]}, new Error('private'))
  await client.session()
  const [row] = await client.list()
  assert.equal(formatXmr(row.balance_piconero), '18446744.073709551615')
  assert.equal(row.unlocked_balance_piconero, null)
  await assert.rejects(client.approve(vault, proposal, {
    epoch: row.current_epoch, verified_intent_hash: proposal,
  }), {code:'network'})
  assert.equal(calls.length, 3)
  const post = calls[2]
  assert.equal(post.method, 'POST')
  assert.equal(post.path, '/api/vaults/'+vault+'/proposals/'+proposal+'/approve')
  assert.equal(new Headers(post.headers).get('X-Conclave-CSRF'), csrf)
  assert.deepEqual(JSON.parse(post.body), {epoch:max, verified_intent_hash:proposal})
})

test('rejects malformed balances, IDs and unsafe numbers', async t => {
  const bad = [0, -1, '-1', '01', '1.0', '18446744073709551616', '1e2']
  const {client} = setup(t, ...bad.map(balance_piconero => ({vaults:[{...summary,balance_piconero}]})))
  for (const _ of bad) await assert.rejects(client.list(), {code:'invalid_response'})
  await assert.rejects(client.status('../session'), {code:'invalid_input'})
})

test('propagates abort and invalidates credentials on 401', async t => {
  const {client,calls} = setup(t, {csrf}, new Response('private',{status:401}))
  await client.session()
  await assert.rejects(client.status(vault, AbortSignal.abort()), {name:'AbortError'})
  await assert.rejects(client.list(), {code:'unauthorized'})
  await assert.rejects(client.sync(vault), {code:'unauthorized'})
  assert.equal(calls.length, 3)
})

test('audit follows empty pages and enforces UTF-8 byte offsets', async t => {
  const row = {kind:'tx_submitted', seq:'1', timestamp_ms:max, epoch:'2', proposal_id:proposal,
    prev_entry_blake3:'0'.repeat(64), entry_blake3:proposal, tx_hashes:['épreuve']}
  const json = JSON.stringify(row), split = json.indexOf('preuve')
  const page = {vault_id:vault, chain_valid:true, diagnostic:null, head:proposal, entries:[]}
  const next = '1.'+proposal+'.'+(split+1)
  const start = {...page,next,fragment:{seq:'1',offset:'0',text:json.slice(0,split),last:false}}
  const end = offset => ({...page,next:null,fragment:{seq:'1',offset:String(offset),text:json.slice(split),last:true}})
  const {client,calls} = setup(t,start,end(split+1),start,end(split))
  assert.deepEqual((await client.audit(vault)).entries,[row])
  assert.equal(calls[1].path,'/api/vaults/'+vault+'/audit?after='+next)
  await assert.rejects(client.audit(vault),{code:'invalid_response'})
})

test('file and QR transport preserves bytes and maps expired handles', async t => {
  const report = {applied:1,duplicate:0,deferred:0,rejected:0}
  const blob = new Blob([new Uint8Array([0,255])],{type:'application/octet-stream'})
  const {client,calls} = setup(t,{csrf},new Response(blob),report,{handle:proposal},
    {received:1,total:2},{report},new Response(null,{status:410}))
  await client.session()
  const file = await client.exportBundle(vault)
  assert.deepEqual(await client.importBundle(vault,file),report)
  assert.deepEqual(await calls[2].body.arrayBuffer(), await blob.arrayBuffer())
  const handle = await client.startQr(vault,{direction:'import'})
  assert.deepEqual(await client.pushQr(vault,handle,'a'),{received:1,total:2})
  assert.deepEqual(await client.pushQr(vault,handle,'b'),{report})
  await assert.rejects(client.stopQr(vault,handle),{code:'expired'})
})

test('only HTTP adapter accesses fetch', () => {
  for (const path of readdirSync('src',{recursive:true})) {
    if (/\.[jt]sx?$/.test(path) && path !== 'client/HttpConclaveClient.ts')
      assert.doesNotMatch(readFileSync('src/'+path,'utf8'), /\bfetch\b/, path)
  }
})

test('inspection binds both IDs and validates exact displayed amounts', async t => {
  const review = {
    vault_id:vault, proposal_id:proposal, epoch:max, proposer:0, verified_locally:true,
    verified_intent_hash:vault, baton_step:0, baton_signers:[], assigned_next:null,
    recipients:[{address:'address',amount_piconero:'1',amount_xmr:'0.000000000001'}],
    fee_piconero:'2',fee_xmr:'0.000000000002',change_piconero:'0',change_address:'',
    change_xmr:'0.000000000000',change_verified:false,unlock_time:'0',amount_in_piconero:'3',
    eligible_signers:[0,1],memo:null,
  }
  const {client,calls} = setup(t,{csrf},review,{...review,vault_id:proposal},
    {...review,proposal_id:vault},{...review,fee_xmr:'0.000000000003'},
    Response.json({error:'daemon_upgrade_required'},{status:502}))
  await client.session()
  assert.deepEqual(await client.inspect(vault,proposal),review)
  for (let i=0; i<3; i++)
    await assert.rejects(client.inspect(vault,proposal),{code:'invalid_response'})
  await assert.rejects(client.approve(vault,proposal,review),{code:'daemon_upgrade_required'})
  assert.deepEqual(JSON.parse(calls.at(-1).body),{epoch:max,verified_intent_hash:vault})
  assert.equal(calls.length,6)
})

test('audit discards inconsistent snapshots and returns broken-chain diagnostics', async t => {
  const page = {vault_id:vault,chain_valid:true,head:proposal,diagnostic:null,fragment:null,
    next:'1.'+proposal,entries:[{kind:'vault_created',seq:'1',timestamp_ms:'0',
      prev_entry_blake3:'0'.repeat(64),entry_blake3:vault}]}
  const diagnostic = {vault_id:vault,chain_valid:false,head:null,diagnostic:'invalid_audit_chain',entries:[]}
  const {client} = setup(t,page,{...page,head:vault,next:null,entries:[]},
    {...diagnostic,next:null,fragment:null})
  await assert.rejects(client.audit(vault),{code:'invalid_response'})
  assert.deepEqual(await client.audit(vault),diagnostic)
})

test('setup, sync and decisions preserve vault and proposal routing', async t => {
  const identity = {vault_id:vault,name:null,network:'mainnet',threshold_m:2,total_n:3}
  const invite = {...identity,invite:'CV1',invite_qr_svg:null}
  const {pending_actions,current_epoch,...base} = summary
  const status = {...base,active_proposal:null,pending_proposals:[],quarantined_proposals:[],
    airgap:{peers:[]},local_alias:'A',local_index:null,primary_address:null,roster_members:[],roster_hash:null,
    sas_words:null,wallet_height:max,synced_peers_count:0,required_sync_peers:1,
    sync_available:false,transport_error:false,wallet_error:false,pending_outbox_len:0,
    recovery:null,halted_recovery_epochs:[]}
  const {client,calls} = setup(t,{csrf},invite,summary,status,status,status,status,status,
    new Response('<svg/>',{headers:{'Content-Type':'image/svg+xml'}}))
  await client.session()
  assert.deepEqual(await client.init({alias:'A',threshold_m:2,total_n:3,network:'mainnet'}),invite)
  assert.deepEqual(await client.join({alias:'A',invite:'CV1'}),summary)
  assert.deepEqual(await client.status(vault),status)
  await client.sync(vault)
  await client.propose(vault,{destinations:[{address:'address',amount_xmr:'1'}]})
  await client.reject(vault,proposal,'no')
  await client.cancel(vault,proposal)
  assert.equal(await (await client.nextQr(vault,proposal)).text(),'<svg/>')
  assert.deepEqual(calls.slice(3).map(c => c.path),[
    'status','sync','proposals','proposals/'+proposal+'/reject',
    'proposals/'+proposal+'/cancel','airgap/qr/next',
  ].map(route => '/api/vaults/'+vault+'/'+route))
})
