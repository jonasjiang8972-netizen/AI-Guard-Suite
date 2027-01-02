import { Alert, Button, Card, Checkbox, Collapse, Form, Input, InputNumber, Link, Modal, Popconfirm, Radio, Select, Skeleton, Space, Switch, Table, Tag } from '@arco-design/web-react'
import { useEffect, useRef, useState } from 'react'
import { type User, api, download, may, upload, useData } from '../api'
import { Failed, Panel, Reason, Time, Title, options, pages, useAsk, useToast } from '../ui'
import { FileRules } from './Outside'

const COLOR = ['', 'gray', 'arcoblue', 'orange', 'red', 'magenta'], MODES = { observe: '观察：只记录', block: '按处置执行' }
const fresh = (t: string, d: any) => ({ template: t, mode: 'observe', grades: 4, levels: {}, actions: d.templates[t].actions, items: [], window: 50, overlap: 20, daily_limit: d.templates[t].daily_limit, version: 0 })
const same = (a: any, b: any) => JSON.stringify(a) === JSON.stringify(b)

function ItemForm({ item, d, grades, onClose, onSave }: { item: any; d: any; grades: number; onClose: () => void; onSave: (i: any) => void }) {
  const [form] = Form.useForm(), method = Form.useWatch('method', form) ?? item.method
  async function save() { try { const v = await form.validate(); onSave({ ...v, miss: v.miss ?? '', enabled: item.enabled, values: (v.method === 'regex' ? [v.values] : String(v.values).split(/[;；\n]/)).map((s: string) => s.trim()).filter(Boolean) }) } catch { /* 字段下面会提示 */ } }
  const need = [{ required: true, message: '必填' }]
  return <Modal visible title={item.id ? '修改识别项' : '添加识别项'} okText="确定" onOk={save} onCancel={onClose} style={{ width: 600 }}>
    <Form form={form} layout="vertical" initialValues={{ ...item, values: item.method === 'regex' ? item.values[0] : item.values.join('；') }}>
      <Form.Item label="编号" field="id" extra="小写字母、数字和连字符" rules={[{ required: true, match: /^[a-z0-9][a-z0-9-]{1,39}$/, message: '只能用小写字母、数字和连字符，2 到 40 个' }]}><Input disabled={!!item.id} className="mono" /></Form.Item>
      <Form.Item label="名称" field="name" rules={need}><Input maxLength={60} /></Form.Item>
      <Space size="large"><Form.Item label="类型" field="type"><Select style={{ width: 150 }} options={options(d.types)} /></Form.Item><Form.Item label="级别" field="level"><Select style={{ width: 120 }} options={d.levels[grades].map((l: string, i: number) => ({ value: i + 1, label: l }))} /></Form.Item><Form.Item label="方式" field="method"><Radio.Group type="button" options={[{ value: 'keyword', label: '关键词' }, { value: 'regex', label: '正则' }]} /></Form.Item></Space>
      <Form.Item label={method === 'regex' ? '正则' : '关键词'} field="values" extra={method === 'regex' ? '' : '几个词用分号隔开'} rules={need}><Input.TextArea className={method === 'regex' ? 'mono' : ''} autoSize={{ minRows: 2 }} /></Form.Item>
      <Form.Item label="应命中的样例" field="hit" extra="提交时会用它检查一遍" rules={need}><Input maxLength={500} /></Form.Item><Form.Item label="不该命中的样例" field="miss"><Input maxLength={500} /></Form.Item></Form></Modal>
}

export function Dlp({ user }: { user: User }) {
  const { data: d, error, reload } = useData<any>('/api/dlp', 15000), [cfg, setCfg] = useState<any>(null), [item, setItem] = useState<any>(null), [saving, setSaving] = useState(false), [failed, setFailed] = useState(''), [text, setText] = useState(''), [tried, setTried] = useState<any>(null), [errors, setErrors] = useState<string[]>([])
  const [form] = Form.useForm(), ask = useAsk(), toast = useToast(), file = useRef<HTMLInputElement>(null), edit = may(user, 'dlp')
  const live = d?.config, base = useRef<any>(null)
  // 别人改过而自己还没动时，跟着更新；自己改到一半的不覆盖
  useEffect(() => { if (d && (cfg === null || same(cfg, base.current))) { base.current = live ?? null; setCfg(live ?? null) } }, [d])
  if (!d) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation text={{ rows: 8 }} />}</Card>
  const dirty = cfg && !same(cfg, live), names = cfg ? d.levels[cfg.grades] : [], up = (v: any) => setCfg({ ...cfg, ...v }), custom = (v: any) => up({ ...v, template: 'custom' })
  const level = (b: any) => cfg.levels[b.id] ?? b.level
  const Level = ({ n }: { n: number }) => <Tag size="small" color={COLOR[n]}>{names[n - 1]}</Tag>
  async function submit() {
    let v: any
    try { v = await form.validate() } catch { return }
    setFailed('')
    try { await api('/api/dlp', 'POST', { config: cfg, reason: v.reason }); toast('已提交审批，通过后几秒内生效'); setSaving(false); base.current = cfg; reload() } catch (e) { setFailed((e as Error).message) }
  }
  async function attempt() { setFailed(''); try { setTried(await api('/api/dlp/try', 'POST', { config: cfg, text })) } catch (e) { setTried(null); setFailed((e as Error).message) } }
  async function pick(f?: File) {
    if (!f) return
    setErrors([])
    try {
      const r = await upload(`/api/dlp/parse?kind=${f.name.toLowerCase().endsWith('.xlsx') ? 'xlsx' : 'md'}&grades=${cfg.grades}`, f), ids = new Set(r.items.map((i: any) => i.id))
      if (r.items.length) up({ items: [...cfg.items.filter((i: any) => !ids.has(i.id)), ...r.items] })
      setErrors(r.errors); toast(`读到 ${r.items.length} 条${r.errors.length ? `，${r.errors.length} 行有问题没有收` : ''}`, !r.errors.length)
    } catch (e) { setErrors([(e as Error).message]) }
    if (file.current) file.current.value = ''
  }
  const keep = (k: string, lv: number, on: boolean) => { const now = cfg.actions[lv] ?? []; custom({ actions: { ...cfg.actions, [lv]: on ? [...now.filter((x: string) => !(k === 'block' && x === 'redact') && !(k === 'redact' && x === 'block')), k] : now.filter((x: string) => x !== k) } }) }
  return <><Failed error={error} retry={reload} />
    {d.pending && <Alert type="info" style={{ marginBottom: 16 }} content={<>{d.pending.by} 提交的改动在等流程审批。<Link href="#/rules/changes">去查看</Link></>} />}
    <Card><Title extra={<Space>{may(user, 'observe') && live && live.mode !== 'observe' && <Button status="danger" onClick={() => ask({ title: 'DLP 退回观察', action: '退回观察', danger: true, done: '已退回，几秒内生效', impact: <p>立即停止脱敏和拦截，只记录。不需要审批。</p>, run: async reason => { await api('/api/dlp/observe', 'POST', { reason }); base.current = cfg; reload() } })}>退回观察</Button>}{edit && dirty && <Button onClick={() => { setCfg(live ?? null); base.current = live ?? null }}>放弃改动</Button>}{edit && dirty && <Button type="primary" disabled={!!d.pending} onClick={() => { setFailed(''); setSaving(true) }}>提交审批</Button>}</Space>}>DLP 策略</Title>
      <p className="muted" style={{ marginBottom: 12 }}>{live ? <>现在是“{live.template === 'custom' ? '自定义' : d.templates[live.template].name}”模板，{live.mode === 'observe' ? '只记录' : '按处置执行'}。</> : '还没有启用。选一套模板开始，建议先用“观察”看几天。'}适用于经过两个网关的输入、工具返回和输出。</p>
      <div className="picks">{Object.entries<any>(d.templates).map(([k, t]) => <button type="button" key={k} className={`pick${cfg?.template === k ? ' on' : ''}`} disabled={!edit} aria-pressed={cfg?.template === k} onClick={() => setCfg(cfg ? { ...cfg, template: k, actions: t.actions, daily_limit: t.daily_limit, levels: {} } : fresh(k, d))}><strong>{t.name}</strong><span>{t.about}</span></button>)}</div>
      {cfg && <Form layout="vertical" style={{ marginTop: 16 }} disabled={!edit}><Form.Item label="模式"><Radio.Group value={cfg.mode} onChange={mode => up({ mode })} options={options(MODES)} /></Form.Item></Form>}</Card>
    {cfg && <><Card><Title>分级和处置</Title>
      <Table rowKey="n" pagination={false} scroll={{ x: 640 }} data={names.map((name: string, i: number) => ({ n: i + 1, name }))} columns={[{ title: '级别', width: 90, render: (_, r: any) => <Level n={r.n} /> }, { title: '包含什么', render: (_, r: any) => [...d.builtin.filter((b: any) => level(b) === r.n).map((b: any) => b.name), ...cfg.items.filter((x: any) => x.level === r.n).map((x: any) => x.name)].join('、') || <span className="muted">没有</span> },
        ...['redact', 'alert', 'block'].map(k => ({ title: d.actions[k], width: 80, render: (_: any, r: any) => <Checkbox aria-label={`${r.name}：${d.actions[k]}`} disabled={!edit || r.n === 1 && k !== 'alert'} checked={(cfg.actions[r.n] ?? []).includes(k)} onChange={on => keep(k, r.n, on)} /> })), { title: '7 天命中', width: 100, render: (_, r: any) => d.hits[r.n] ?? 0 }]} />
      <p className="muted" style={{ marginTop: 8 }}>什么都不勾的级别只记录。弹窗提醒员工要等浏览器插件（二期）。</p></Card>
    <Card><Title extra={edit && <Space wrap><Button onClick={() => download('/api/dlp/template.xlsx', 'dlp-items.xlsx')}>下载 Excel 模板</Button><Button onClick={() => download('/api/dlp/template.md', 'dlp-items.md')}>下载 Markdown 模板</Button><Button onClick={() => file.current?.click()}>批量导入</Button><Button type="primary" onClick={() => setItem({ id: '', name: '', type: 'custom', level: 3, method: 'keyword', values: [], hit: '', miss: '', enabled: true })}>添加</Button><input ref={file} type="file" accept=".xlsx,.md" hidden onChange={e => pick(e.target.files?.[0])} /></Space>}>客户识别项</Title>
      {errors.length > 0 && <Alert type="error" closable style={{ marginBottom: 12 }} title={`${errors.length} 处没有导入`} content={errors.slice(0, 20).map(e => <p key={e}>{e}</p>)} afterClose={() => setErrors([])} />}
      <Table rowKey="id" data={cfg.items} pagination={pages(10, true)} scroll={{ x: 760 }} noDataElement="还没有。公司自己的项目代号、合同编号等，平台认不出来，要在这里加。" columns={[{ title: '名称', render: (_, i: any) => <>{i.name}<div className="mono muted">{i.id}</div></> }, { title: '类型', width: 110, render: (_, i: any) => d.types[i.type] }, { title: '级别', width: 80, render: (_, i: any) => <Level n={i.level} /> }, { title: '关键词或正则', render: (_, i: any) => <span className={i.method === 'regex' ? 'mono' : ''}>{i.values.slice(0, 5).join('、')}{i.values.length > 5 && ` 等 ${i.values.length} 个`}</span> },
        { title: '启用', width: 70, render: (_, i: any) => <Switch size="small" aria-label={`启用 ${i.name}`} disabled={!edit} checked={i.enabled} onChange={enabled => up({ items: cfg.items.map((x: any) => x.id === i.id ? { ...x, enabled } : x) })} /> }, { title: '', width: 130, render: (_, i: any) => edit && <Space><Button size="mini" onClick={() => setItem(i)}>修改</Button><Popconfirm title="删除这一项？提交审批后才生效。" onOk={() => up({ items: cfg.items.filter((x: any) => x.id !== i.id) })}><Button size="mini" status="danger">删除</Button></Popconfirm></Space> }]} /></Card>
    <Card><Title>试一试</Title><Input.TextArea value={text} onChange={setText} maxLength={5000} placeholder="贴一段文字，看会命中什么、怎么处置。不保存，用的是上面还没提交的设置。" autoSize={{ minRows: 3 }} /><Button style={{ marginTop: 12 }} disabled={!text.trim()} onClick={attempt}>检查</Button>{failed && !saving && <Failed error={failed} />}
      {tried && <div style={{ marginTop: 12 }}>{tried.hits.length === 0 ? <p>没有命中，照常放行。</p> : tried.hits.map((h: any) => <p key={h.level}><Tag size="small" color={COLOR[names.indexOf(h.level) + 1]}>{h.level}</Tag> {h.what.join('、')}：{h.action}</p>)}{tried.hits.length > 0 && (tried.blocked ? <p className="caution">整条会被拦截。</p> : <><p className="muted">处置后变成：</p><pre className="secret">{tried.text}</pre></>)}</div>}</Card>
    <Card><Collapse bordered={false}><Collapse.Item name="more" header="高级设置：内置识别项的级别、流式检查、预警线、级数">
      <Space size="large" wrap style={{ marginBottom: 16 }}><label>每攒多少字查一次 <InputNumber disabled={!edit} min={20} max={500} value={cfg.window} onChange={v => custom({ window: v })} style={{ width: 90 }} /></label><label>前后重叠多少字 <InputNumber disabled={!edit} min={10} max={200} value={cfg.overlap} onChange={v => custom({ overlap: v })} style={{ width: 90 }} /></label><label>同一个人一天命中多少次预警 <InputNumber disabled={!edit} min={1} max={10000} value={cfg.daily_limit} onChange={v => custom({ daily_limit: v })} style={{ width: 90 }} /></label>
        <label>级数 <Radio.Group disabled={!edit} type="button" value={cfg.grades} onChange={g => custom({ grades: g, actions: Object.fromEntries(Object.entries(cfg.actions).filter(([k]) => +k <= g)), levels: Object.fromEntries(Object.entries(cfg.levels).filter(([, v]: any) => v <= g)), items: cfg.items.map((i: any) => ({ ...i, level: Math.min(i.level, g) })) })} options={[{ value: 4, label: '四级' }, { value: 5, label: '五级' }]} /></label></Space>
      <Table rowKey="id" size="small" data={d.builtin} pagination={false} scroll={{ x: 560 }} columns={[{ title: '内置识别项', dataIndex: 'name' }, { title: '类型', render: (_, b: any) => d.types[b.type] }, { title: '怎么认', dataIndex: 'method' }, { title: '级别', width: 130, render: (_, b: any) => <Select size="small" aria-label={`${b.name}的级别`} disabled={!edit} value={level(b)} onChange={v => { const { [b.id]: _, ...rest } = cfg.levels; custom({ levels: v === b.level ? rest : { ...rest, [b.id]: v } }) }} options={names.map((l: string, i: number) => ({ value: i + 1, label: l }))} /> }]} /></Collapse.Item>
      {d.log.length > 0 && <Collapse.Item name="log" header="变更记录">{d.log.map((x: any) => <p key={x.version}><Time v={x.at} />　版本 {x.version}　<span className="muted">{x.by}，{x.how}：{x.reason}</span></p>)}</Collapse.Item>}</Collapse></Card></>}
    <FileRules user={user} />
    {item && <ItemForm item={item} d={d} grades={cfg.grades} onClose={() => setItem(null)} onSave={v => { if (!item.id && cfg.items.some((x: any) => x.id === v.id)) return toast('这个编号已经有了', false); up({ items: item.id ? cfg.items.map((x: any) => x.id === v.id ? v : x) : [...cfg.items, v] }); setItem(null) }} />}
    <Panel title="提交审批" width={520} open={saving} onClose={() => setSaving(false)} footer={<Button type="primary" onClick={submit}>提交</Button>}><Failed error={failed} /><p style={{ marginBottom: 16 }}>审批单上会列出每一级处置、级别和识别项的变化。{cfg?.mode !== 'observe' && '通过后立即按处置执行，会开始脱敏和拦截。'}</p><Form form={form} layout="vertical"><Reason /></Form></Panel></>
}
