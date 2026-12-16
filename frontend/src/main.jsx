import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { ShieldCheck, Fingerprint, ArrowUpRight, Landmark, ArrowRight, LogOut, KeyRound, Activity, Shield, History, LockKeyhole, RefreshCw, CheckCircle2, AlertCircle } from 'lucide-react';
import { api, session, passkey, money, date, riskText } from './api';
import Admin from './Admin';
import './style.css';

const auth = '/api/v1/auth/';
const page = location.pathname;
function Home() {
  return <>
    <section className="hero">
      <div><div className="kicker">Identity & transaction security</div>
        <h1>One passkey.<br/>Two layers of trust.</h1>
        <p>Sign in without a password. Approve a specific payment with a fresh passkey check. Explore both steps with a simulated ABC Bank account.</p>
        <a className="primary" href="/bank">Open demo bank <ArrowRight/></a>
      </div>
      <div className="art" aria-hidden="true"><div className="orbit"><div className="seal"><Fingerprint size={94} strokeWidth={1.3}/></div>
        <span><LockKeyhole/></span><span><ShieldCheck/></span><span><KeyRound/></span></div></div>
    </section>
    <section className="features">{[
      [Activity,'Risk checks','Browser context, failed attempts and amount determine whether to shorten or block approval.'],
      [Shield,'Replay protection','A challenge works once. Each authorization is bound to the original recipient and amount.'],
      [History,'Security auditing','A chain of SHA-256 hashes helps administrators detect changes to recorded events.']
    ].map(([Icon,title,text]) => <article key={title}><Icon/><h3>{title}</h3><p>{text}</p></article>)}</section>
  </>;
}

function Guest({run,refresh,notify}) {
  const [name,setName] = useState('');
  async function ceremony(register) {
    const path = auth + (register ? 'register/' : 'login/');
    const options = await api(path+'options','POST',register ? {username:name} : {});
    const credential = await passkey(options,register);
    await api(path+'verify','POST',credential);
    if (register) notify('Passkey registered. Sign in with your new passkey.');
    else await refresh();
  }
  return <div className="guest panel">
    <div className="symbol"><Landmark/></div><div className="kicker">ABC Bank · Simulation</div>
    <h1>Welcome to ABC Bank</h1><p>Use your device unlock or security key. Biometric data stays on your device.</p>
    <button onClick={()=>run('Waiting for passkey',()=>ceremony(false))}><Fingerprint/>Sign in with passkey</button>
    <form onSubmit={e=>{e.preventDefault();run('Creating passkey',()=>ceremony(true));}}>
      <h3>New customer</h3><label>Username<input required autoComplete="username" placeholder="Choose a username" value={name}
        onChange={e=>setName(e.target.value)} maxLength="64" pattern="[a-zA-Z0-9_.\-]+"/></label>
      <button className="secondary"><KeyRound/>Register with passkey</button>
    </form>
  </div>;
}

function Bank({user,run,notify,refresh}) {
  const [account,setAccount] = useState(null);
  const [keys,setKeys] = useState([]);
  const [offset,setOffset] = useState(0);
  const [view,setView] = useState(null);
  const [complete,setComplete] = useState(null);
  const [admin,setAdmin] = useState(false);
  const [recipient,setRecipient] = useState('');
  const [amount,setAmount] = useState('');
  async function load(start=0) {
    const current = await api('/bank-api/account?offset='+start);
    setAccount(current);setOffset(start);
  }
  useEffect(()=>{run('Loading account',async()=>{
    await load();
    setKeys(await api('/api/v1/credentials'));
    setAdmin(user.role === 'ADMIN');
  });},[]);
  function reset() { setView(null);setComplete(null);setRecipient('');setAmount(''); }
  async function prepare() {
    const [rupees,paise=''] = amount.split('.');
    const amountMinor = Number(rupees)*100 + Number(paise.padEnd(2,'0'));
    if (!Number.isSafeInteger(amountMinor) || amountMinor<1) throw Error('Enter a positive amount with up to two decimal places.');
    const draft = await api('/bank-api/transfers','POST',{recipient,amountMinor});
    setView(draft);await load();
  }
  async function approve() {
    const payment = view.payment;
    const path = '/api/v1/transactions/'+payment.id;
    let approved = view;
    if (view.status !== 'AUTHORIZED') {
      const options = await api(path+'/challenge','POST',payment);
      const assertion = await passkey(options);
      approved = await api(path+'/authorize','POST',{payment,assertion});
      setView(approved);
    }
    const result = await api('/bank-api/transfers/'+payment.id+'/execute','POST',{});
    setComplete({payment,paid:result.status==='PAID'});setView(null);await load();
  }
  async function reject() {
    await api('/bank-api/transfers/'+view.payment.id+'/reject','POST',{});
    setComplete({payment:view.payment,paid:false});setView(null);await load();
  }
  async function resume(id) {
    const current = await api('/api/v1/transactions/'+id);
    if (!['PENDING','AUTHORIZED'].includes(current.status)) throw Error('Transfer is '+current.status.toLowerCase()+'.');
    setComplete(null);setView(current);window.scrollTo(0,0);
  }
  if (!account) return <p>Retrieving your simulated account…</p>;
  return <>
    <div className="title"><div><div className="kicker"><Landmark/> ABC Bank · Simulation</div><h1>Welcome, {user.username}</h1></div>
      <button className="secondary" onClick={()=>run('Refreshing',()=>load(offset))}><RefreshCw/>Refresh</button></div>
    {location.search.includes('admin=required') && !admin && <p className="notice">Administrator access is required for the security dashboard.</p>}
    <div className="bankgrid">
      <div className="balance panel"><div className="kicker">Simulated balance</div><strong>{money(account.balance)}</strong>
        <p>INR · Demo funds only</p><div className="session"><ShieldCheck/> Passkey verified</div><small>{riskText(user.risk)}</small></div>
      <section className="panel transfer">
        {complete ? <><div className="kicker">Simulated payment</div><h2>{complete.paid?'Transfer complete':'Transfer rejected'}</h2>
          <p>{money(complete.payment.amountMinor)} to {complete.payment.recipient}</p><small>{complete.payment.id}</small>
          <button onClick={reset}>New transfer <ArrowRight/></button></> :
        view ? <><h2>Review transfer</h2><strong>{money(view.payment.amountMinor)}</strong><p>To <b>{view.payment.recipient}</b> · ABC Bank</p>
          <small>{riskText(view.risk)} · Expires {date(view.validUntil)}</small><small>{view.payment.id}</small>
          <button onClick={()=>run('Verifying transfer',approve)}><Fingerprint/>{view.status==='AUTHORIZED'?'Complete authorized transfer':'Approve with passkey'}</button>
          {view.status==='PENDING' && <button className="text" onClick={()=>run('Rejecting',reject)}>Reject transfer</button>}
          <button className="text" onClick={reset}>Back to account</button></> :
        <form onSubmit={e=>{e.preventDefault();run('Checking transfer',prepare);}}>
          <h2>Send simulated money</h2><label>Recipient ID<input required placeholder="e.g. rahul" value={recipient} maxLength="100" pattern="[a-zA-Z0-9_.@\-]+" onChange={e=>setRecipient(e.target.value)}/></label>
          <label>Amount (INR)<input required placeholder="0.00" inputMode="decimal" pattern="[0-9]{1,8}([.][0-9]{1,2})?" value={amount} onChange={e=>setAmount(e.target.value)}/></label>
          <button>Review transfer <ArrowRight/></button>
        </form>}
      </section>
    </div>
    <section className="panel space"><h2>Transfer history</h2>
      {!account.history.length && <p>No simulated transfers yet.</p>}
      {account.history.map(({payment:p,status,paidAt})=><div className="row" key={p.id}>
        <div className="symbol"><ArrowUpRight/></div><div className="grow"><b>{p.recipient}</b><small>{date(paidAt || p.createdAt)}</small></div>
        {status==='PENDING' && <button className="text" onClick={()=>run('Checking status',()=>resume(p.id))}>Review</button>}
        <span className={'tag '+status}>{status}</span><b>{money(p.amountMinor)}</b>
      </div>)}
      <div className="actions">{offset>0 && <button className="text" onClick={()=>run('Loading',()=>load(offset-20))}>Newer</button>}
        {account.history.length===20 && <button className="text" onClick={()=>run('Loading',()=>load(offset+20))}>Older</button>}</div>
    </section>
    <details className="panel space"><summary>Manage passkeys</summary>{keys.map(key=><div className="row" key={key.id}>
      <span className="grow">Created {date(key.createdAt)} · {key.status}</span>
      {key.status==='ACTIVE' && <button className="text" onClick={()=>run('Revoking',async()=>{
        if(!confirm('Revoking your only passkey permanently locks this account. Continue?'))return;
        await api('/api/v1/credentials/'+key.id,'DELETE');await refresh();notify('Passkey revoked.');
      })}>Revoke</button>}</div>)}</details>
  </>;
}

function App() {
  const [user,setUser] = useState(undefined);
  const [busy,setBusy] = useState('');
  const [notice,setNotice] = useState(null);
  function notify(text,error=false){setNotice({text,error});}
  async function refresh(){setUser(await session());}
  async function run(label,action) {
    if(busy)return;
    setNotice(null);setBusy(label);
    try {await action();}
    catch(error){
      if(error.status===403) setUser(null);
      notify(error.name==='NotAllowedError'?'Passkey cancelled or timed out. Try again.':error.message,true);
    } finally {setBusy('');}
  }
  useEffect(()=>{run('Checking session',refresh);},[]);
  return <>
    <header><nav><a className="brand" href="/"><ShieldCheck/>SecureAuth</a>
      <a className={page==='/bank'?'active':''} href="/bank">Demo bank</a>
      <a className={page==='/admin'?'active':''} href="/admin">Administration</a>
      {user && <button className="text" onClick={()=>run('Signing out',async()=>{
        await api(auth+'logout','POST'); location.assign('/bank');
      })}><LogOut/>Sign out</button>}</nav></header>
    <main aria-busy={!!busy}>
      {(busy||notice) && <div role="status" className={'notice '+(notice?.error?'error':'')}>
        {busy?<RefreshCw/>:notice.error?<AlertCircle/>:<CheckCircle2/>}{busy?busy+'…':notice.text}
        {notice && <button className="text" onClick={()=>setNotice(null)}>Dismiss</button>}</div>}
      <fieldset disabled={!!busy}>
        {page==='/'?<Home/>:user===undefined?null:!user?<Guest {...{run,refresh,notify}}/>:
          page==='/admin'&&user.role==='ADMIN'?<Admin run={run}/>:<Bank {...{user,run,notify,refresh}}/>}
      </fieldset>
    </main><footer>SecureAuth · Local demonstration · No real money is transferred</footer>
  </>;
}
createRoot(document.getElementById('root')).render(<App/>);
