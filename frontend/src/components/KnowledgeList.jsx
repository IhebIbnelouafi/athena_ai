// Shows the notes Athena retrieved. The ones the verdict cites are highlighted.
function KnowledgeList({ items, cited = [] }) {
  if (!items || items.length === 0) return null // nothing retrieved: show nothing

  return (
    <div className="extracted">
      <p className="extracted__title">Knowledge consulted</p>
      <ul className="knowledge">
        {items.map((k) => (
          <li
            key={k.id}
            className={`knowledge__item ${cited.includes(k.id) ? 'knowledge__item--cited' : ''}`}
          >
            <p className="knowledge__head">
              <span>{k.id}</span>
              {k.title}
            </p>
            <p className="knowledge__text">{k.text}</p>
          </li>
        ))}
      </ul>
    </div>
  )
}

export default KnowledgeList