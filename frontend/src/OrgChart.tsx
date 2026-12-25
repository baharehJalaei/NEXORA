import {useState} from "react";
import {type Directory,type Position,fa,name,label} from "./access-api";
type Props={data:Directory;edit:(kind:string,id?:number,context?:Record<string,unknown>)=>void;inspect:(id:number)=>void};

function UnitBranch({d,parent,current,select}:{d:Directory,parent:number|null,current:number|null,select:(id:number)=>void}){
  return <ul className="unit-branch">{d.units.filter(i=>i.parent===parent).map(u=><li key={u.id}>
    <details open><summary><button className={current===u.id?"tree-selected":""} onClick={e=>{e.preventDefault();select(u.id)}}><span className="tree-icon">{u.parent?"▤":"▣"}</span>{u.name}<span className="count">{fa(d.positions.filter(p=>p.unit===u.id).length)}</span></button></summary>
    {d.units.some(x=>x.parent===u.id)&&<UnitBranch d={d} parent={u.id} current={current} select={select}/>}</details>
  </li>)}</ul>
}
function Card({p,d,edit,inspect,selected,pick}:{p:Position,d:Directory,edit:Props["edit"],inspect:Props["inspect"],selected:number|null,pick:(id:number)=>void}){
  const limit=p.capacity, filled=limit!==null&&p.members.length>=limit;
  return <article className={"org-node "+(p.id===selected?"node-selected ":"")+(!p.active?"node-inactive":"")} onClick={()=>pick(p.id)}>
    <div className="node-top"><span>{name(d.units,p.unit)}</span><span className={"status-dot "+(p.active?"":"off")}/></div>
    <button className="node-title" onClick={()=>pick(p.id)}>{p.name}</button>
    <div className="node-mode"><span className={p.mode==="exclusive"?"tag purple":"tag"}>{label(p.mode)}</span><span className={filled?"capacity-full":""}>{fa(p.members.length)} از {limit===null?"نامحدود":fa(limit)}</span></div>
    <div className="capacity-track"><span style={{width:limit?Math.min(100,p.members.length/limit*100)+"%":p.members.length?"100%":"0%"}}/></div>
    <div className="occupants">{p.members.length?p.members.map(id=><button key={id} onClick={e=>{e.stopPropagation();inspect(id)}}><span className="avatar">{name(d.users,id)[0]}</span><span>{name(d.users,id)}{!d.users.find(u=>u.id===id)?.active&&<small> (غیرفعال)</small>}</span></button>):<span className="vacancy">سمت خالی</span>}</div>
    <button className="node-action" onClick={e=>{e.stopPropagation();edit("positions",p.id)}}>ویرایش و انتصاب</button>
  </article>
}
function Branch({p,d,edit,inspect,selected,pick,visible}:{p:Position,d:Directory,edit:Props["edit"],inspect:Props["inspect"],selected:number|null,pick:(id:number)=>void,visible:Set<number>}){
  const children=d.positions.filter(x=>x.parent===p.id&&visible.has(x.id));
  return <li><Card p={p} d={d} edit={edit} inspect={inspect} selected={selected} pick={pick}/>
    {children.length>0&&<ul>{children.map(x=><Branch key={x.id} p={x} d={d} edit={edit} inspect={inspect} selected={selected} pick={pick} visible={visible}/>)}</ul>}</li>
}
export function OrgChart({data:d,edit,inspect}:Props){
  const [unit,setUnit]=useState<number|null>(null),[selected,setSelected]=useState<number|null>(null),[search,setSearch]=useState(""),[scale,setScale]=useState(100),[mode,setMode]=useState("chart");
  const units=new Set<number>(unit?[unit]:d.units.map(u=>u.id));
  if(unit) for(let i=0;i<d.units.length;i++)d.units.forEach(u=>{if(u.parent!==null&&units.has(u.parent))units.add(u.id)});
  const visible=new Set(d.positions.filter(p=>units.has(p.unit)&&[p.name,...p.members.map(i=>name(d.users,i))].join(" ").includes(search.trim())).map(p=>p.id));
  const roots=d.positions.filter(p=>visible.has(p.id)&&(p.parent===null||!visible.has(p.parent)));
  const selectedPosition=d.positions.find(p=>p.id===selected);
  return <div className="chart-area">
    <div className="chart-toolbar"><div><h2>چارت سازمانی</h2><small>{d.organization.name} · {fa(d.units.length)} واحد · {fa(d.positions.length)} سمت</small></div>
      <div className="actions"><button onClick={()=>edit("units",undefined,{parent:unit??d.units.find(u=>u.parent===null)?.id??null})}>+ {d.units.length?"واحد":"ثبت ریشه سازمان"}</button><button className="primary" disabled={!d.units.length} onClick={()=>edit("positions",undefined,{unit:unit??d.units[0]?.id,parent:selectedPosition?.id??null})}>+ سمت جدید</button></div></div>
    <div className="chart-kpis"><div><span>سمت‌های فعال</span><strong>{fa(d.positions.filter(p=>p.active).length)}</strong></div><div><span>سمت‌های خالی</span><strong>{fa(d.positions.filter(p=>p.active&&!p.members.length).length)}</strong></div><div><span>ظرفیت محدود</span><strong>{fa(d.positions.filter(p=>p.capacity!==null).length)}</strong></div><div><span>افراد منصوب</span><strong>{fa(new Set(d.positions.filter(p=>p.active).flatMap(p=>p.members)).size)}</strong></div></div>
    <div className="chart-layout"><section className="chart-tree"><div className="subhead">درختواره واحدها</div><button className={"all-units "+(unit===null?"tree-selected":"")} onClick={()=>setUnit(null)}>همه واحدها</button><UnitBranch d={d} parent={null} current={unit} select={setUnit}/>
    {unit!==null&&<div className="tree-actions"><button onClick={()=>edit("units",unit)}>ویرایش واحد</button><button onClick={()=>edit("units",undefined,{parent:unit})}>افزودن زیرواحد</button></div>}</section>
    <section className="chart-board"><div className="board-tools"><input value={search} onChange={e=>setSearch(e.target.value)} placeholder="جست‌وجوی سمت یا فرد"/>
    <div className="seg"><button className={mode==="chart"?"chosen":""} onClick={()=>setMode("chart")}>چارت</button><button className={mode==="list"?"chosen":""} onClick={()=>setMode("list")}>فهرست</button></div>
    {mode==="chart"&&<div className="seg"><button onClick={()=>setScale(n=>Math.max(50,n-10))}>−</button><button onClick={()=>setScale(100)}>{fa(scale)}٪</button><button onClick={()=>setScale(n=>Math.min(150,n+10))}>+</button></div>}
    </div>
    {roots.length===0?<div className="empty"><h3>سمتی در این محدوده ثبت نشده</h3><p>برای آغاز چارت، سمت و واحد مربوط را تعریف کنید.</p>{d.units.length>0&&<button className="primary" onClick={()=>edit("positions",undefined,{unit:unit??d.units[0].id,parent:null})}>ثبت سمت</button>}</div>:mode==="chart"?<div className="chart-scroll"><div className="chart-canvas" style={{zoom:scale/100}}><ul className="org-tree">{roots.map(p=><Branch key={p.id} p={p} d={d} edit={edit} inspect={inspect} selected={selected} pick={setSelected} visible={visible}/>)}</ul></div></div>:
    <div className="position-grid">{d.positions.filter(p=>visible.has(p.id)).map(p=><Card key={p.id} p={p} d={d} edit={edit} inspect={inspect} selected={selected} pick={setSelected}/>)}</div>}
    </section></div>
    {selectedPosition&&<section className="selection-bar"><strong>{selectedPosition.name}</strong><span>گزارش به {name(d.positions,selectedPosition.parent)}</span><span>گروه‌های سمت: {selectedPosition.groups.map(g=>name(d.groups,g)).join("، ")||"ندارد"}</span><button onClick={()=>edit("positions",undefined,{parent:selectedPosition.id,unit:selectedPosition.unit})}>+ سمت زیرمجموعه</button><button onClick={()=>setSelected(null)}>بستن</button></section>}
  </div>
}
