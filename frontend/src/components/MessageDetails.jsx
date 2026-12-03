import CopyButton from './CopyButton'
import { KINDS } from '../ui'

const MAX_LINKS = 20

const AUTH_TONE = {
  pass: 'success',
  fail: 'critical',
  softfail: 'warning',
  none: 'warning',
  neutral: 'warning',
  temperror: 'warning',
  permerror: 'warning',
}

// "spf=pass; dkim=fail" -> [{ name: 'SPF', result: 'pass' }, ...]
function parseAuth(raw = '') {
  const found = []
  const re = /\b(spf|dkim|dmarc)=([a-z]+)/gi
  let match
  while ((match = re.exec(raw))) found.push({ name: match[1].toUpperCase(), result: match[2].toLowerCase() })
  return found
}

// What was read from the input: headers, authentication results, attachments, links and the text itself.
function MessageDetails({ extracted }) {
  const e = extracted || {}
  const rows = [
    ['From', e.sender],
    ['Reply-To', e.reply_to],
    ['Subject', e.subject],
  ].filter(([, value]) => value)
  const auth = parseAuth(e.auth_results)
  const attachments = e.attachments || []
  const links = e.links || []
  const hasAnything = rows.length || auth.length || attachments.length || links.length || e.text

  return (
    <section className="card" aria-labelledby="message-title">
      <header className="card__header">
        <h3 id="message-title" className="card__title">
          Message details
        </h3>
        <span className="card__meta">{KINDS[e.source] || e.source}</span>
      </header>

      <div className="card__body details">
        {!hasAnything && <p className="muted">No structured details were extracted from this input.</p>}

        {rows.length > 0 && (
          <dl className="kv">
            {rows.map(([key, value]) => (
              <div key={key}>
                <dt>{key}</dt>
                <dd className="mono">{value}</dd>
              </div>
            ))}
          </dl>
        )}

        {auth.length > 0 && (
          <div>
            <p className="eyebrow">Claimed authentication results</p>
            <p className="card__note">These values come from the submitted email headers and are not independently verified.</p>
            <div className="chips">
              {auth.map((a) => (
                <span key={a.name + a.result} className={`chip chip--${AUTH_TONE[a.result] || 'neutral'}`}>
                  <strong>{a.name}</strong> {a.result}
                </span>
              ))}
            </div>
          </div>
        )}

        {attachments.length > 0 && (
          <div>
            <p className="eyebrow">Attachments ({attachments.length})</p>
            <ul className="list-mono">
              {attachments.map((name) => (
                <li key={name}>
                  <code>{name}</code>
                </li>
              ))}
            </ul>
          </div>
        )}

        {links.length > 0 && (
          <div>
            <p className="eyebrow">Links ({links.length})</p>
            <ul className="list-mono">
              {links.slice(0, MAX_LINKS).map((url) => (
                <li key={url}>
                  <code>{url}</code><CopyButton value={url} label="Copy suspicious URL"/>
                </li>
              ))}
            </ul>
            {links.length > MAX_LINKS && <p className="card__note">+ {links.length - MAX_LINKS} more not shown.</p>}
            <p className="card__note">Links are shown as text on purpose: nothing from a suspicious message is made clickable.</p>
          </div>
        )}

        {e.anchors?.length > 0 && <div><p className="eyebrow">Link destinations</p><ul className="list-mono">{e.anchors.map((a,i)=><li key={i}><span>{a.text} → {a.href}</span></li>)}</ul></div>}
        {e.text && (
          <details className="disclosure">
            <summary>Message content ({e.text.length.toLocaleString()} characters)</summary>
            <pre className="pre">{e.text}</pre>
          </details>
        )}
      </div>
    </section>
  )
}

export default MessageDetails
