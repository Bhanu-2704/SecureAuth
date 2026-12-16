import React, {useEffect,useState} from 'react';
import {ShieldCheck, ShieldAlert, RefreshCw} from 'lucide-react';
import {api,date,money} from './api';

const root = '/api/v1/admin/';
const tabs = {
  'Audit events': ['audit/events', ['Sequence','Event','Outcome','Details','Time'], e=>[e.sequence,e.type,e.outcome,e.metadata||'—',date(e.createdAt)]],
  'Customers': ['users',['Username','Role','Status','Active keys','Joined'],u=>[u.username,u.role,u.status,u.passkeys,date(u.created_at)]],
  'Passkeys': ['credentials',['Customer','Reference','Status','Registered','Last used'],k=>[k.username,k.id,k.status,date(k.created_at),date(k.last_used_at)]],
  'Transactions': ['transactions',['Customer','Recipient','Amount','Decision','Risk score','Created'],t=>[t.username,t.recipient,t.currency==='INR'?money(t.amount_minor):t.amount_minor+' minor '+t.currency,t.status,t.risk_score??'—',date(t.created_at)]]
};

export default function Admin({run}) {
  const [report,setReport] = useState(null);
  const [tab,setTab] = useState('Audit events');
  const [pages,setPages] = useState([0]);
  async function load(name=tab,stack=[0]) {
    const [route] = tabs[name];
    const cursor = stack.at(-1);
    const query = name==='Audit events' ? '?limit=25'+(cursor?'&before='+cursor:'') : '?offset='+cursor;
    const [stats,chain,rows] = await Promise.all(['statistics','audit/verify',route+query].map(path=>api(root+path)));
    setReport({stats,chain,rows});setTab(name);setPages(stack);
  }
  useEffect(()=>{run('Verifying audit chain',()=>load());},[]);
  if(!report)return <p>Loading protected security data…</p>;
  const {stats,chain,rows} = report;
  const [,columns,render] = tabs[tab];
  const counts = [['Customers',stats.users],['Active keys',stats.passkeys],['Sign-ins',stats.successes],['Failed sign-ins',stats.failures],
    ['Approvals',stats.approvals],['Rejected',stats.rejected],['Risk blocks',stats.blocked]];
  return <>
    <div className="title"><div><div className="kicker">SecureAuth · Administrator</div><h1>Security overview</h1></div>
      <button className="secondary" onClick={()=>run('Checking integrity',()=>load())}><RefreshCw/>Refresh & verify</button></div>
    <div className={'notice '+(chain.valid?'':'error')}>{chain.valid?<ShieldCheck/>:<ShieldAlert/>}
      {chain.valid?'Audit chain verified · '+chain.checked+' events':'Integrity failure at sequence '+chain.firstInconsistent}</div>
    <div className="metrics">{counts.map(([label,value])=><div key={label}><small>{label}</small><strong>{value}</strong></div>)}</div>
    <section className="panel space"><div className="tabs">{Object.keys(tabs).map(name=>
      <button className={'text '+(tab===name?'active':'')} key={name} onClick={()=>run('Loading records',()=>load(name))}>{name}</button>)}</div>
      <div className="scroll"><table><thead><tr>{columns.map(c=><th key={c}>{c}</th>)}</tr></thead>
        <tbody>{rows.map(row=><tr key={row.id||row.username}>{render(row).map((value,i)=>
          <td key={i}>{value}</td>)}</tr>)}</tbody></table></div>{!rows.length&&<p>No records to display.</p>}
      <div className="actions">{pages.length>1&&<button className="text" onClick={()=>run('Loading',()=>load(tab,pages.slice(0,-1)))}>Previous</button>}
        {rows.length===25&&<button className="text" onClick={()=>run('Loading',()=>load(tab,[...pages,tab==='Audit events'?rows.at(-1).sequence:pages.at(-1)+25]))}>Next</button>}</div>
    </section>
  </>;
}
