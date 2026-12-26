import {useEffect, useLayoutEffect, useRef, useState} from 'react'
import {api, errorText} from '../api'

export const ruleKey = (s: string) => s.trim().replaceAll('/', '\\').toLowerCase()

export function RunningApps(props: {draft: string, onAdd: (values: string[]) => void, onClose: () => void}) {
    const dialog = useRef<HTMLDialogElement>(null)
    const [apps, setApps] = useState<Awaited<ReturnType<typeof api.listRunningApps>>>([])
    const [query, setQuery] = useState('')
    const [byPath, setByPath] = useState(true)
    const [selected, setSelected] = useState(new Set<string>())
    const [loading, setLoading] = useState(true)
    const [error, setError] = useState('')

    const refresh = async () => {
        setLoading(true)
        setError('')
        try {
            setApps(await api.listRunningApps())
        } catch (e) {
            setApps([])
            setError(errorText(e))
        } finally {
            setLoading(false)
        }
    }
    useEffect(() => { void refresh() }, [])
    useLayoutEffect(() => {
        const d = dialog.current!
        const opener = document.activeElement
        d.showModal()
        d.querySelector('input')?.focus()
        return () => {
            d.close()
            if (opener instanceof HTMLElement) opener.focus()
        }
    }, [])

    const existing = new Set(props.draft.split('\n').map(ruleKey))
    const search = ruleKey(query)
    const added = new Map<string, string>()
    const rows = apps.map(a => {
        const id = ruleKey(a.path || a.name)
        const fallback = byPath && !a.readablePath
        const value = byPath && a.readablePath ? a.path : a.name
        const listed = existing.has(ruleKey(value)) || existing.has(ruleKey(a.name))
        const reason = a.self ? '本程序 · 已自动直连' : listed ? '已在清单' : ''
        const checked = !reason && selected.has(id)
        if (checked) added.set(ruleKey(value), value)
        if (!id.includes(search) && !ruleKey(a.name).includes(search)) return null
        return <label key={id} className={'app-row' + (reason ? ' unavailable' : '')}>
            <input type="checkbox" disabled={!!reason || loading} checked={checked} onChange={() => {
                const next = new Set(selected)
                if (checked) next.delete(id)
                else next.add(id)
                setSelected(next)
            }}/>
            <strong title={a.name}>{a.name}</strong>
            <span className="muted" title={a.path}>{a.path || (fallback ? '无法读取路径，将使用进程名' : '无法读取路径')}</span>
            {reason && <span>{reason}</span>}
        </label>
    }).filter(Boolean)

    return <dialog className="modal app-picker" ref={dialog} aria-label="从运行中程序选择"
        onCancel={e => {e.preventDefault(); props.onClose()}}
        onKeyDown={e => {
            if (e.key === 'Escape') {
                e.preventDefault()
                props.onClose()
                return
            }
            if (e.key !== 'Tab') return
            const controls = e.currentTarget.querySelectorAll<HTMLElement>('input:enabled, button:enabled')
            const first = controls[0], last = controls[controls.length - 1]
            if (e.target === (e.shiftKey ? first : last)) {
                e.preventDefault()
                const target = e.shiftKey ? last : first
                target.focus()
            }
        }}>
        <h3>从运行中程序选择</h3>
        <div className="app-search">
            <input type="search" aria-label="搜索进程名或路径" placeholder="搜索进程名或路径" value={query}
                onChange={e => setQuery(e.target.value)}/>
            <button disabled={loading} onClick={refresh}>{loading ? '读取中…' : '刷新'}</button>
            <span className="muted small">添加格式</span>
            <div className="segmented compact" role="group" aria-label="添加格式">
                <button aria-pressed={byPath} className={byPath ? 'on' : ''} onClick={() => setByPath(true)}>完整路径</button>
                <button aria-pressed={!byPath} className={!byPath ? 'on' : ''} onClick={() => setByPath(false)}>进程名</button>
            </div>
        </div>
        <div className="app-list" aria-busy={loading}>
            {error ? <p className="bad" role="alert">{error}</p> : rows.length ? rows
                : <p className="empty">{loading ? '正在读取…' : '没有匹配的程序'}</p>}
        </div>
        <div className="modal-actions">
            <span className="muted small" role="status">已选 {added.size} 项{!byPath && '，同名程序将一起匹配'}</span>
            <button onClick={props.onClose}>取消</button>
            <button className="primary" disabled={loading || !added.size} onClick={() => {
                props.onAdd([...added.values()])
                props.onClose()
            }}>添加到清单</button>
        </div>
    </dialog>
}
