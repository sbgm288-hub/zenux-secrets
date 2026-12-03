import { Component, type ReactNode } from 'react'

interface State { error: Error | null }

export class ErrorBoundary extends Component<{ children: ReactNode }, State> {
  state: State = { error: null }

  static getDerivedStateFromError(error: Error) {
    return { error }
  }

  render() {
    if (this.state.error) {
      return (
        <div style={{
          height: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center',
          background: '#07070b', color: '#e2e8f0', fontFamily: 'system-ui', flexDirection: 'column', gap: 8,
        }}>
          <div style={{ fontSize: 14, fontWeight: 500 }}>Something went wrong rendering the dashboard.</div>
          <div style={{ fontSize: 12, color: '#52526a' }}>{this.state.error.message}</div>
        </div>
      )
    }
    return this.props.children
  }
}
