import {useEffect, useState} from 'react'
import {api, errorText, modes, Overview, routeModes, RouteMode} from '../api'
import {Banner, Card, Modal} from '../components'
import {RunningApps, ruleKey} from './RunningApps'

const lists = {
    process: ['processes', 'processFolders'],
    global: ['excludedProcesses', 'excludedFolders', 'globalDirectCidrs'],
    ip: ['targets'],
} as const
type List = typeof lists[RouteMode][number]
const strictHint = '未知来源的公网连接将按规则代理或阻断，可能影响 WSL2、Hyper-V 等内核转发。双栈环境要求 IPv6 中继可用。'
const labels: Record<List, string> = {
    processes: '程序', processFolders: '文件夹', targets: '目标 IP',
    excludedProcesses: '排除程序', excludedFolders: '排除文件夹', globalDirectCidrs: '直连网段',
}

export function Rules(props: {overview: Overview, refresh: () => Promise<void>, onDirtyChange: (dirty: boolean) => void}) {
    const {overview: o, onDirtyChange} = props
    const idle = o.status.state === 'idle'
    const global = o.mode === 'global'
    const ip = o.mode === 'ip'
    const [tabs, setTabs] = useState({process: 0, global: 0, ip: 0})
    const active = lists[o.mode][tabs[o.mode]]
    const folders = active === 'processFolders' || active === 'excludedFolders'
    const hosts = ip || active === 'globalDirectCidrs'
    const [drafts, setDrafts] = useState<Partial<Record<List, string>>>({})
    const [working, setWorking] = useState(false)
    const [message, setMessage] = useState<{kind: 'error' | 'info', text: string} | null>(null)
    const [dialog, setDialog] = useState<'apps' | 'builtin' | 'strict' | null>(null)
    const locked = !idle || working || !!o.lockError
    const saved = (key: List) => o[key].join('\n')
    const value = (key: List) => drafts[key] ?? saved(key)
    const dirty = (key: List) => value(key) !== saved(key)
    const changed = (mode: RouteMode) => lists[mode].some(dirty)
    const anyDirty = routeModes.some(changed)
    const text = value(active)
    const edit = (next: string) => setDrafts(d => ({...d, [active]: next}))

    useEffect(() => {
        onDirtyChange(anyDirty)
        return () => onDirtyChange(false)
    }, [anyDirty, onDirtyChange])
    useEffect(() => {
        if (!idle) setDialog(null)
    }, [idle])

    const run = async (fn: () => Promise<void>, reload = true) => {
        if (locked) return
        setMessage(null)
        setWorking(true)
        try {
            await fn()
            if (reload) await props.refresh()
        } catch (e) {
            setMessage({kind: 'error', text: errorText(e)})
        } finally {
            setWorking(false)
        }
    }

    const add = (paths: string[]) => {
        if (!paths.length) return
        const seen = new Set(text.split('\n').map(ruleKey))
        const added = paths.filter(path => {
            const key = ruleKey(path)
            if (seen.has(key)) return false
            seen.add(key)
            return true
        })
        if (added.length) edit([text.trimEnd(), ...added].filter(Boolean).join('\n'))
        setMessage({kind: 'info', text: added.length ? '已添加到清单，请点击保存。' : '所选条目已在清单中。'})
    }
    const pick = () => run(async () => {
        if (folders) add([await (global ? api.pickExcludeFolder() : api.pickProcessFolder())].filter(Boolean))
        else add(await (global ? api.pickExcludeFiles() : api.pickProcessFiles()))
    }, false)

    const save = () => run(async () => {
        const lines = (key: List) => value(key).split('\n')
        if (ip) await api.setTargets(lines('targets'))
        else if (global) await api.setGlobalRules(lines('excludedProcesses'), lines('excludedFolders'), lines('globalDirectCidrs'))
        else await api.setProcessRules(lines('processes'), lines('processFolders'))
        await props.refresh()
        const remaining = {...drafts}
        for (const key of lists[o.mode]) delete remaining[key]
        setDrafts(remaining)
        setMessage({kind: 'info', text: '已保存' + modes[o.mode] + '规则'})
    }, false)

    const hint = hosts ? '每行填写一个 IPv4、IPv6 地址或 CIDR 网段。'
        : folders ? '每行一个文件夹完整路径，包含所有子文件夹。'
        : '每行一个进程名或可执行文件完整路径，支持 * 通配符。'

    return (
        <div className="page fill">
            <Card className="fill rules-card" title={global ? '全局规则' : ip ? '目标 IP' : '进程规则'} actions={<>
                {global && <>
                    <button className="proxy-switch" role="switch" aria-checked={o.strictGlobal}
                            disabled={locked} title={idle ? strictHint : '停止加速后可切换严格防泄露'}
                            onClick={() => run(() => api.setStrictGlobal(!o.strictGlobal))}>严格防泄露</button>
                    <button className="link small" aria-label="严格防泄露说明" onClick={() => setDialog('strict')}>说明</button>
                </>}
                <div className="segmented compact" role="group" aria-label="代理模式">
                    {routeModes.map(mode => <button key={mode} className={mode === o.mode ? 'on' : ''}
                        aria-pressed={mode === o.mode} disabled={locked}
                        onClick={() => mode !== o.mode && run(() => api.setMode(mode))}>
                        {modes[mode]}{changed(mode) && ' *'}
                    </button>)}
                </div>
            </>}>
                <div className="route-choice">
                    {!ip && <div className="segmented compact" role="group" aria-label="规则类型">
                        {lists[o.mode].map((key, i) => <button key={key} className={active === key ? 'on' : ''}
                            aria-pressed={active === key} disabled={working} onClick={() => {
                                setMessage(null)
                                setTabs({...tabs, [o.mode]: i})
                            }}>{labels[key]}{dirty(key) && ' *'}</button>)}
                    </div>}
                    <p className="muted small">{hint}</p>
                </div>
                {message && <Banner kind={message.kind} onClose={() => setMessage(null)}>{message.text}</Banner>}
                <textarea key={active} className="process-input" aria-label={labels[active] + '清单'} rows={3} value={text}
                          onChange={e => {setMessage(null); edit(e.target.value)}}
                          placeholder={hosts ? '203.0.113.10\n203.0.113.0/24' : folders ? 'D:\\Games\\MyGame' : 'Game.exe'}
                          spellCheck={false} disabled={locked}/>
                <div className="form-actions">
                    {!hosts && <button onClick={pick} disabled={locked}>{folders ? '选择文件夹…' : '选择程序…'}</button>}
                    {!hosts && !folders && <button onClick={() => setDialog('apps')} disabled={locked}>从运行中程序选择…</button>}
                    {global && hosts && <button onClick={() => setDialog('builtin')}>查看内置局域网段</button>}
                    <button className="primary" onClick={save} disabled={locked || !changed(o.mode)}>保存</button>
                    {idle && changed(o.mode) && <span className="unsaved small" role="status">有未保存修改</span>}
                    {!idle && <span className="muted small">请先停止加速</span>}
                    {o.lockError && <span className="muted small" title={o.lockError}>分流核心已占用</span>}
                    {global && <span className="muted small dns-hint">排除程序仍受整机 DNS 防泄露保护</span>}
                </div>
            </Card>
            {dialog === 'strict' && <Modal title="严格防泄露" onClose={() => setDialog(null)}>
                <p>开关单独保存，仅在全局模式生效。局域网和自定义直连网段仍然直连。</p>
                <p>无法识别来源的公网连接，默认经节点代理。只要已保存的排除清单中有程序或文件夹，这类连接就会被阻断。</p>
                <p>可能影响 WSL2、Hyper-V 等内核转发。双栈环境要求 IPv6 中继可用。程序退出或崩溃后不提供断网保护。</p>
            </Modal>}
            {dialog === 'apps' && idle && <RunningApps draft={text} onClose={() => setDialog(null)} onAdd={add}/>}
            {dialog === 'builtin' && <Modal title="内置局域网及保留网段（只读）" onClose={() => setDialog(null)}>
                <div className="builtin-ranges">{o.builtinDirectCidrs.map(cidr => <code key={cidr}>{cidr}</code>)}</div>
            </Modal>}
        </div>
    )
}
