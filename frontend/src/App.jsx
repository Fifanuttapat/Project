import { useEffect, useState } from 'react'
import { api } from './api'

export default function App() {
  const [users, setUsers] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  useEffect(() => {
    api.get('/users')
      .then(res => setUsers(res.data))
      .catch(err => setError(err.message))
      .finally(() => setLoading(false))
  }, [])

  return (
    <div style={{ padding: 24, color: '#000000ff' }}>
      <h1>Users</h1>
      {loading && <p>Loading…</p>}
      {error && <p style={{color:'#f66'}}>Error: {error}</p>}
      <ul>
        {users.map(u => (
          <li key={u.id}>{u.name} — {u.email}</li>
        ))}
      </ul>
    </div>
  )
}
