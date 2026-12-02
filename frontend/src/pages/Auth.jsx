import { useState } from 'react';
import { register, login } from '../services/api.js';

export default function Auth({ onAuthenticated, initialError = '' }) {

    const [mode, setMode] = useState('login');
    const [name, setName] = useState('');
    const [email, setEmail] = useState('');
    const [password, setPassword] = useState('');
    const [confirm, setConfirm] = useState('');
    const [error, setError] = useState(initialError);
    const [busy, setBusy] = useState(false);
    const [showPassword, setShowPassword] = useState(false);

    const isRegister = mode === 'register';

    function toggle() {
        setMode(isRegister ? 'login' : 'register');
        setPassword('');
        setConfirm('');
        setError('');
        setShowPassword(false);
    }

    async function submit(e) {
        e.preventDefault();

        if (isRegister && password !== confirm) {
            setError('Passwords do not match.');
            return;
        }

        setBusy(true);
        setError('');

        try {
            const user = await (
                isRegister
                    ? register({ name, email, password })
                    : login({ email, password })
            );

            setPassword('');
            setConfirm('');
            setShowPassword(false);
            onAuthenticated(user);

        } catch (e) {
            setError(e.message);
        } finally {
            setBusy(false);
        }
    }

    return (
        <div className="auth-layout">

            <section className="auth-intro">

                <div className="brand">
                    <span className="brand-icon">CS</span>
                    <span>
                        CloudShield
                        <small>Security workspace</small>
                    </span>
                </div>

                <div>
                    <p className="eyebrow">AWS SECURITY POSTURE</p>

                    <h1>Know what is exposed.</h1>

                    <p>
                        Inspect cloud resources, track configuration risks
                        and keep assessments in your own workspace.
                    </p>
                </div>

                <small>
                    Read-only AWS assessments · Local application
                </small>

            </section>

            <section className="auth-content">

                <div className="auth-form">

                    <p className="eyebrow">PERSONAL WORKSPACE</p>

                    <h1>
                        {isRegister ? 'Create an account' : 'Sign in'}
                    </h1>

                    <p className="muted">
                        {isRegister
                            ? 'Register to save credentials and assessment history.'
                            : 'Access your saved AWS settings and assessments.'}
                    </p>

                    {error && (
                        <div role="alert" className="notice error">
                            {error}
                        </div>
                    )}

                    <form className="stack-form" onSubmit={submit}>

                        {isRegister && (
                            <label>
                                Full name
                                <input
                                    autoComplete="name"
                                    required
                                    minLength={2}
                                    maxLength={100}
                                    value={name}
                                    onChange={e => setName(e.target.value)}
                                />
                            </label>
                        )}

                        <label>
                            Email address
                            <input
                                type="email"
                                autoComplete="email"
                                required
                                maxLength={254}
                                value={email}
                                onChange={e => setEmail(e.target.value)}
                            />
                        </label>

                        <label>
                            Password
                            <input
                                type={showPassword ? 'text' : 'password'}
                                autoComplete={isRegister
                                    ? 'new-password'
                                    : 'current-password'}
                                required
                                minLength={isRegister ? 10 : undefined}
                                maxLength={128}
                                value={password}
                                onChange={e => setPassword(e.target.value)}
                            />
                        </label>

                        {isRegister && (
                            <>
                                <small className="muted">
                                    Use at least 10 characters.
                                </small>

                                <label>
                                    Confirm password
                                    <input
                                        type={showPassword ? 'text' : 'password'}
                                        autoComplete="new-password"
                                        required
                                        value={confirm}
                                        onChange={e => setConfirm(e.target.value)}
                                    />
                                </label>
                            </>
                        )}

                        <label
                            style={{
                                display: 'flex',
                                flexDirection: 'row',
                                alignItems: 'center',
                                gap: '8px',
                                cursor: 'pointer'
                            }}
                        >
                            <input
                                type="checkbox"
                                checked={showPassword}
                                onChange={e => setShowPassword(e.target.checked)}
                                style={{
                                    width: 'auto',
                                    margin: 0
                                }}
                            />
                            Show password
                        </label>

                        <button className="btn primary" disabled={busy}>
                            {busy
                                ? 'Please wait…'
                                : isRegister
                                    ? 'Create account'
                                    : 'Sign in'}
                        </button>

                    </form>

                    <p className="auth-switch">

                        {isRegister
                            ? 'Already registered?'
                            : 'New to CloudShield?'}

                        {' '}

                        <button
                            className="link"
                            onClick={toggle}
                            disabled={busy}
                        >
                            {isRegister ? 'Sign in' : 'Create an account'}
                        </button>

                    </p>

                </div>

            </section>

        </div>
    );
}