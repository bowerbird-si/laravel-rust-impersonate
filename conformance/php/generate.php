<?php

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Illuminate\Auth\AuthManager;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Illuminate\Config\Repository as ConfigRepository;
use Illuminate\Container\Container;
use Illuminate\Contracts\Auth\Authenticatable as AuthenticatableContract;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Cookie\CookieJar;
use Illuminate\Database\Eloquent\ModelNotFoundException;
use Illuminate\Events\Dispatcher;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Auth\User as AuthenticatableUser;
use Illuminate\Http\Request;
use Illuminate\Routing\Redirector;
use Illuminate\Routing\Router;
use Illuminate\Routing\UrlGenerator;
use Illuminate\Session\ArraySessionHandler;
use Illuminate\Session\Store as SessionStore;
use Illuminate\Support\Facades\Facade;
use Illuminate\View\Compilers\BladeCompiler;
use Lab404\Impersonate\Controllers\ImpersonateController;
use Lab404\Impersonate\Events\LeaveImpersonation;
use Lab404\Impersonate\Events\TakeImpersonation;
use Lab404\Impersonate\Exceptions\InvalidUserProvider;
use Lab404\Impersonate\Exceptions\MissingUserProvider;
use Lab404\Impersonate\ImpersonateServiceProvider;
use Lab404\Impersonate\Middleware\ProtectFromImpersonation;
use Lab404\Impersonate\Models\Impersonate as ImpersonateTrait;
use Lab404\Impersonate\Services\ImpersonateManager;
use Symfony\Component\HttpKernel\Exception\HttpException;

// Deterministic environment
date_default_timezone_set('UTC');

class DefaultTraitUser extends AuthenticatableUser
{
    use ImpersonateTrait;

    protected $table = 'default_users';
    public $timestamps = false;
    protected $guarded = [];

    public function save(array $options = []): bool
    {
        return true;
    }
}

class SyntheticUser extends AuthenticatableUser
{
    use ImpersonateTrait;

    protected $table = 'users';
    public $timestamps = false;
    protected $guarded = [];

    public function canImpersonate(): bool
    {
        return (bool) ($this->attributes['is_admin'] ?? false);
    }

    public function canBeImpersonated(): bool
    {
        return (bool) ($this->attributes['can_be_impersonated'] ?? false);
    }

    public function save(array $options = []): bool
    {
        return true;
    }
}

class SyntheticOtherUser extends SyntheticUser
{
    protected $table = 'other_users';
}

class ArrayTestUserProvider implements UserProvider
{
    /** @var array<string, SyntheticUser> */
    private array $users = [];

    /**
     * @param list<SyntheticUser> $users
     */
    public function __construct(array $users)
    {
        foreach ($users as $user) {
            $this->users[(string) $user->getAuthIdentifier()] = $user;
        }
    }

    public function retrieveById($identifier): ?AuthenticatableContract
    {
        return $this->users[(string) $identifier] ?? null;
    }

    public function retrieveByToken($identifier, #[\SensitiveParameter] $token): ?AuthenticatableContract
    {
        $user = $this->retrieveById($identifier);
        if ($user && hash_equals((string) $user->getRememberToken(), (string) $token)) {
            return $user;
        }
        return null;
    }

    public function updateRememberToken(AuthenticatableContract $user, #[\SensitiveParameter] $token): void
    {
        $user->setRememberToken($token);
    }

    public function retrieveByCredentials(#[\SensitiveParameter] array $credentials): ?AuthenticatableContract
    {
        return null;
    }

    public function validateCredentials(AuthenticatableContract $user, #[\SensitiveParameter] array $credentials): bool
    {
        return false;
    }

    public function rehashPasswordIfRequired(
        AuthenticatableContract $user,
        #[\SensitiveParameter] array $credentials,
        bool $force = false
    ): void {
    }
}

/**
 * @return array{
 *   app: Application,
 *   manager: ImpersonateManager,
 *   session: SessionStore,
 *   events: Dispatcher,
 *   cookies: CookieJar,
 *   router: Router,
 *   blade: BladeCompiler,
 *   users: array<string, SyntheticUser>,
 *   other_users: array<string, SyntheticOtherUser>,
 *   dispatched: array<int, array<string, mixed>>
 * }
 */
function makeSandbox(
    array $impersonateOverrides = [],
    ?Request $request = null,
    array $extraGuards = [],
    array $extraProviders = []
): array {
    $app = new Application(__DIR__);
    Container::setInstance($app);
    Facade::clearResolvedInstances();
    Facade::setFacadeApplication($app);

    $users = [
        'admin' => new SyntheticUser([
            'id' => 1,
            'name' => 'Admin User',
            'email' => 'admin@example.test',
            'password' => 'hash-admin-v1',
            'remember_token' => 'tok-admin-initial',
            'is_admin' => true,
            'can_be_impersonated' => true,
        ]),
        'member' => new SyntheticUser([
            'id' => 2,
            'name' => 'Member User',
            'email' => 'member@example.test',
            'password' => 'hash-member-v1',
            'remember_token' => 'tok-member-initial',
            'is_admin' => false,
            'can_be_impersonated' => true,
        ]),
        'protected' => new SyntheticUser([
            'id' => 3,
            'name' => 'Protected User',
            'email' => 'protected@example.test',
            'password' => 'hash-protected-v1',
            'remember_token' => 'tok-protected-initial',
            'is_admin' => true,
            'can_be_impersonated' => false,
        ]),
    ];

    $otherUsers = [
        'otheradmin' => new SyntheticOtherUser([
            'id' => 1,
            'name' => 'Other Admin',
            'email' => 'otheradmin@example.test',
            'password' => 'hash-otheradmin-v1',
            'remember_token' => 'tok-otheradmin-initial',
            'is_admin' => true,
            'can_be_impersonated' => true,
        ]),
        'othermember' => new SyntheticOtherUser([
            'id' => 10,
            'name' => 'Other Member',
            'email' => 'othermember@example.test',
            'password' => 'hash-othermember-v1',
            'remember_token' => 'tok-othermember-initial',
            'is_admin' => false,
            'can_be_impersonated' => true,
        ]),
    ];

    $config = new ConfigRepository([
        'app' => [
            'url' => 'https://app.example.test',
            'key' => 'base64:' . base64_encode(str_repeat('a', 32)),
        ],
        'auth' => [
            'defaults' => [
                'guard' => 'web',
                'passwords' => 'users',
            ],
            'guards' => array_merge([
                'web' => [
                    'driver' => 'session',
                    'provider' => 'users',
                ],
                'admin' => [
                    'driver' => 'session',
                    'provider' => 'admins',
                ],
                'otheruser' => [
                    'driver' => 'session',
                    'provider' => 'otherusers',
                ],
            ], $extraGuards),
            'providers' => array_merge([
                'users' => [
                    'driver' => 'array_users',
                    'model' => SyntheticUser::class,
                ],
                'admins' => [
                    'driver' => 'array_users',
                    'model' => SyntheticUser::class,
                ],
                'otherusers' => [
                    'driver' => 'array_other_users',
                    'model' => SyntheticOtherUser::class,
                ],
            ], $extraProviders),
        ],
    ]);
    $app->instance('config', $config);

    $events = new Dispatcher($app);
    $app->instance('events', $events);

    $session = new SessionStore('impersonate_session', new ArraySessionHandler(120));
    $session->setId(str_repeat('a', 40));
    $session->start();
    $session->setPreviousUrl('https://app.example.test/previous');
    $app->instance('session', $session);
    $app->instance('session.store', $session);

    $cookies = new CookieJar();
    $app->instance('cookie', $cookies);

    $req = $request ?? Request::create('https://app.example.test/current', 'GET');
    $req->setLaravelSession($session);
    $app->instance('request', $req);

    $router = new Router($events, $app);
    $app->instance('router', $router);

    $url = new UrlGenerator($router->getRoutes(), $req);
    $url->setSessionResolver(fn () => $session);
    $app->instance('url', $url);

    $redirect = new Redirector($url);
    $redirect->setSession($session);
    $app->instance('redirect', $redirect);

    $auth = new AuthManager($app);
    $auth->provider('array_users', fn () => new ArrayTestUserProvider(array_values($users)));
    $auth->provider('array_other_users', fn () => new ArrayTestUserProvider(array_values($otherUsers)));
    $app->instance('auth', $auth);

    $app->singleton('blade.compiler', fn () => new BladeCompiler(new Filesystem(), sys_get_temp_dir()));

    $provider = new ImpersonateServiceProvider($app);
    $provider->register();

    foreach ($impersonateOverrides as $k => $v) {
        $config->set("laravel-impersonate.$k", $v);
    }

    $provider->boot();

    /** @var BladeCompiler $blade */
    $blade = $app->make('blade.compiler');

    $router->impersonate();
    $router->get('/dashboard', fn () => 'dashboard')->name('dashboard');
    $router->get('/admin-home', fn () => 'admin-home')->name('admin.home');
    $router->getRoutes()->refreshNameLookups();

    $dispatched = [];
    $events->listen(TakeImpersonation::class, function (TakeImpersonation $e) use (&$dispatched): void {
        $dispatched[] = [
            'event' => 'TakeImpersonation',
            'impersonator_id' => $e->impersonator->getAuthIdentifier(),
            'impersonated_id' => $e->impersonated->getAuthIdentifier(),
        ];
    });
    $events->listen(LeaveImpersonation::class, function (LeaveImpersonation $e) use (&$dispatched): void {
        $dispatched[] = [
            'event' => 'LeaveImpersonation',
            'impersonator_id' => $e->impersonator->getAuthIdentifier(),
            'impersonated_id' => $e->impersonated->getAuthIdentifier(),
        ];
    });
    $events->listen(Login::class, function (Login $e) use (&$dispatched): void {
        $dispatched[] = [
            'event' => 'Login',
            'guard' => $e->guard,
            'user_id' => $e->user->getAuthIdentifier(),
        ];
    });
    $events->listen(Logout::class, function (Logout $e) use (&$dispatched): void {
        $dispatched[] = [
            'event' => 'Logout',
            'guard' => $e->guard,
            'user_id' => $e->user?->getAuthIdentifier(),
        ];
    });

    /** @var ImpersonateManager $manager */
    $manager = $app->make(ImpersonateManager::class);

    return [
        'app' => $app,
        'manager' => $manager,
        'session' => $session,
        'events' => $events,
        'cookies' => $cookies,
        'router' => $router,
        'blade' => $blade,
        'users' => $users,
        'other_users' => $otherUsers,
        'dispatched' => &$dispatched,
    ];
}

function writeJson(string $path, array $data): void
{
    $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    if ($json === false) {
        throw new RuntimeException("Failed to encode JSON for $path");
    }
    file_put_contents($path, $json . "\n");
}

$fixturesDir = dirname(__DIR__) . '/fixtures';
if (!is_dir($fixturesDir)) {
    mkdir($fixturesDir, 0777, true);
}

// =========================================================================
// 1. config-defaults.json
// =========================================================================
$rawConfig = require __DIR__ . '/vendor/lab404/laravel-impersonate/config/laravel-impersonate.php';
$sb = makeSandbox();
$configCases = [
    [
        'id' => 'config-default-session-key',
        'key' => 'session_key',
        'default' => $rawConfig['session_key'],
        'getter' => $sb['manager']->getSessionKey(),
    ],
    [
        'id' => 'config-default-session-guard',
        'key' => 'session_guard',
        'default' => $rawConfig['session_guard'],
        'getter' => $sb['manager']->getSessionGuard(),
    ],
    [
        'id' => 'config-default-session-guard-using',
        'key' => 'session_guard_using',
        'default' => $rawConfig['session_guard_using'],
        'getter' => $sb['manager']->getSessionGuardUsing(),
    ],
    [
        'id' => 'config-default-default-impersonator-guard',
        'key' => 'default_impersonator_guard',
        'default' => $rawConfig['default_impersonator_guard'],
        'getter' => $sb['manager']->getDefaultSessionGuard(),
    ],
    [
        'id' => 'config-default-take-redirect-to',
        'key' => 'take_redirect_to',
        'default' => $rawConfig['take_redirect_to'],
        'getter' => $sb['manager']->getTakeRedirectTo(),
    ],
    [
        'id' => 'config-default-leave-redirect-to',
        'key' => 'leave_redirect_to',
        'default' => $rawConfig['leave_redirect_to'],
        'getter' => $sb['manager']->getLeaveRedirectTo(),
    ],
];
writeJson("$fixturesDir/config-defaults.json", [
    'schema' => 1,
    'cases' => $configCases,
]);

// =========================================================================
// 2. manager-flows.json
// =========================================================================
$managerCases = [];

// findUserById cases
$sb = makeSandbox();
$u = $sb['manager']->findUserById(1);
$managerCases[] = [
    'id' => 'find-user-default-guard',
    'input' => ['id' => 1, 'guard' => null],
    'expected' => ['ok' => true, 'user_id' => $u->getAuthIdentifier(), 'name' => $u->name, 'table' => $u->getTable()],
];

$u = $sb['manager']->findUserById(2, 'web');
$managerCases[] = [
    'id' => 'find-user-explicit-guard-web',
    'input' => ['id' => 2, 'guard' => 'web'],
    'expected' => ['ok' => true, 'user_id' => $u->getAuthIdentifier(), 'name' => $u->name, 'table' => $u->getTable()],
];

$u = $sb['manager']->findUserById(3, 'admin');
$managerCases[] = [
    'id' => 'find-user-explicit-guard-admin',
    'input' => ['id' => 3, 'guard' => 'admin'],
    'expected' => ['ok' => true, 'user_id' => $u->getAuthIdentifier(), 'name' => $u->name, 'table' => $u->getTable()],
];

$u = $sb['manager']->findUserById(10, 'otheruser');
$managerCases[] = [
    'id' => 'find-user-explicit-guard-otheruser',
    'input' => ['id' => 10, 'guard' => 'otheruser'],
    'expected' => ['ok' => true, 'user_id' => $u->getAuthIdentifier(), 'name' => $u->name, 'table' => $u->getTable()],
];

$sbErr = makeSandbox([], null, [
    'noprovider' => ['driver' => 'session'],
    'badprovider' => ['driver' => 'session', 'provider' => 'bad_driver_provider'],
], [
    'bad_driver_provider' => ['driver' => 'unknown_driver'],
]);

try {
    $sbErr['manager']->findUserById(1, 'noprovider');
    throw new RuntimeException('Expected MissingUserProvider');
} catch (MissingUserProvider $e) {
    $managerCases[] = [
        'id' => 'find-user-missing-provider',
        'input' => ['id' => 1, 'guard' => 'noprovider'],
        'expected' => ['ok' => false, 'error' => 'MissingUserProvider', 'message' => $e->getMessage()],
    ];
}

try {
    $sbErr['manager']->findUserById(1, 'badprovider');
    throw new RuntimeException('Expected InvalidUserProvider');
} catch (InvalidUserProvider $e) {
    $managerCases[] = [
        'id' => 'find-user-invalid-provider',
        'input' => ['id' => 1, 'guard' => 'badprovider'],
        'expected' => ['ok' => false, 'error' => 'InvalidUserProvider', 'message' => $e->getMessage()],
    ];
}

try {
    $sb['manager']->findUserById(999, 'web');
    throw new RuntimeException('Expected ModelNotFoundException');
} catch (ModelNotFoundException $e) {
    $managerCases[] = [
        'id' => 'find-user-not-found',
        'input' => ['id' => 999, 'guard' => 'web'],
        'expected' => ['ok' => false, 'error' => 'UserNotFound'],
    ];
}

// Initial state
$sb = makeSandbox();
$managerCases[] = [
    'id' => 'state-initial-not-impersonating',
    'expected' => [
        'is_impersonating' => $sb['manager']->isImpersonating(),
        'impersonator_id' => $sb['manager']->getImpersonatorId(),
        'impersonator_found' => $sb['manager']->getImpersonator() !== null,
        'impersonator_guard' => $sb['manager']->getImpersonatorGuardName(),
        'impersonator_guard_using' => $sb['manager']->getImpersonatorGuardUsingName(),
        'current_auth_guard' => $sb['manager']->getCurrentAuthGuardName(),
    ],
];

// getCurrentAuthGuardName for each guard
foreach (['web' => 1, 'admin' => 1, 'otheruser' => 1] as $guardName => $uid) {
    $sb = makeSandbox();
    $sb['app']['auth']->guard($guardName)->loginUsingId($uid);
    $managerCases[] = [
        'id' => "current-auth-guard-$guardName",
        'input' => ['logged_in_guard' => $guardName, 'user_id' => $uid],
        'expected' => ['current_auth_guard' => $sb['manager']->getCurrentAuthGuardName()],
    ];
}

// Take and leave on same guard (web -> web)
$sb = makeSandbox();
$sb['app']['auth']->guard('web')->loginUsingId(1);
$sb['dispatched'] = [];
$sidBeforeTake = $sb['session']->getId();
$takeOk = $sb['manager']->take($sb['app']['auth']->guard('web')->user(), $sb['manager']->findUserById(2, 'web'), 'web');
$sidAfterTake = $sb['session']->getId();
$duringState = [
    'take_ok' => $takeOk,
    'is_impersonating' => $sb['manager']->isImpersonating(),
    'current_user_id' => $sb['app']['auth']->guard('web')->user()?->getAuthIdentifier(),
    'impersonator_id' => $sb['manager']->getImpersonatorId(),
    'impersonator_name' => $sb['manager']->getImpersonator()?->name,
    'impersonator_guard' => $sb['manager']->getImpersonatorGuardName(),
    'impersonator_guard_using' => $sb['manager']->getImpersonatorGuardUsingName(),
    'session_id_changed_on_take' => $sidBeforeTake !== $sidAfterTake,
    'events_after_take' => $sb['dispatched'],
];
$sb['dispatched'] = [];
$leaveOk = $sb['manager']->leave();
$sidAfterLeave = $sb['session']->getId();
$afterState = [
    'leave_ok' => $leaveOk,
    'is_impersonating' => $sb['manager']->isImpersonating(),
    'current_user_id' => $sb['app']['auth']->guard('web')->user()?->getAuthIdentifier(),
    'impersonator_id' => $sb['manager']->getImpersonatorId(),
    'impersonator_guard' => $sb['manager']->getImpersonatorGuardName(),
    'impersonator_guard_using' => $sb['manager']->getImpersonatorGuardUsingName(),
    'session_id_changed_on_leave' => $sidAfterTake !== $sidAfterLeave,
    'admin_remember_token' => $sb['users']['admin']->getRememberToken(),
    'member_remember_token' => $sb['users']['member']->getRememberToken(),
    'events_after_leave' => $sb['dispatched'],
];
$managerCases[] = [
    'id' => 'take-and-leave-same-guard',
    'input' => ['from_guard' => 'web', 'from_id' => 1, 'to_guard' => 'web', 'to_id' => 2],
    'expected' => ['during' => $duringState, 'after_leave' => $afterState],
];

// Take with null guardName (uses default auth guard)
$sb = makeSandbox();
$sb['app']['auth']->guard('web')->loginUsingId(1);
$sb['dispatched'] = [];
$takeOk = $sb['manager']->take($sb['app']['auth']->guard('web')->user(), $sb['manager']->findUserById(2));
$duringNullGuard = [
    'take_ok' => $takeOk,
    'is_impersonating' => $sb['manager']->isImpersonating(),
    'current_user_id' => $sb['app']['auth']->guard('web')->user()?->getAuthIdentifier(),
    'impersonator_id' => $sb['manager']->getImpersonatorId(),
    'impersonator_guard' => $sb['manager']->getImpersonatorGuardName(),
    'impersonator_guard_using' => $sb['manager']->getImpersonatorGuardUsingName(),
];
$leaveOk = $sb['manager']->leave();
$managerCases[] = [
    'id' => 'take-and-leave-null-target-guard',
    'input' => ['from_guard' => 'web', 'from_id' => 1, 'to_guard' => null, 'to_id' => 2],
    'expected' => [
        'during' => $duringNullGuard,
        'leave_ok' => $leaveOk,
        'after_user_id' => $sb['app']['auth']->guard('web')->user()?->getAuthIdentifier(),
        'after_is_impersonating' => $sb['manager']->isImpersonating(),
    ],
];

// Cross-guard: admin -> web -> leave back to admin
$sb = makeSandbox();
$sb['app']['auth']->guard('admin')->loginUsingId(1);
$sb['dispatched'] = [];
$takeOk = $sb['manager']->take(
    $sb['app']['auth']->guard('admin')->user(),
    $sb['manager']->findUserById(2, 'web'),
    'web'
);
$duringCross = [
    'take_ok' => $takeOk,
    'is_impersonating' => $sb['manager']->isImpersonating(),
    'admin_guard_checked' => $sb['app']['auth']->guard('admin')->check(),
    'web_guard_checked' => $sb['app']['auth']->guard('web')->check(),
    'web_user_id' => $sb['app']['auth']->guard('web')->user()?->getAuthIdentifier(),
    'impersonator_id' => $sb['manager']->getImpersonatorId(),
    'impersonator_guard' => $sb['manager']->getImpersonatorGuardName(),
    'impersonator_guard_using' => $sb['manager']->getImpersonatorGuardUsingName(),
    'current_auth_guard' => $sb['manager']->getCurrentAuthGuardName(),
];
$leaveOk = $sb['manager']->leave();
$managerCases[] = [
    'id' => 'take-and-leave-cross-guard',
    'input' => ['from_guard' => 'admin', 'from_id' => 1, 'to_guard' => 'web', 'to_id' => 2],
    'expected' => [
        'during' => $duringCross,
        'after_leave' => [
            'leave_ok' => $leaveOk,
            'is_impersonating' => $sb['manager']->isImpersonating(),
            'admin_guard_checked' => $sb['app']['auth']->guard('admin')->check(),
            'web_guard_checked' => $sb['app']['auth']->guard('web')->check(),
            'admin_user_id' => $sb['app']['auth']->guard('admin')->user()?->getAuthIdentifier(),
        ],
    ],
];

// Different tables/providers: otheruser #1 -> web #2 -> leave
$sb = makeSandbox();
$sb['app']['auth']->guard('otheruser')->loginUsingId(1);
$sb['dispatched'] = [];
$takeOk = $sb['manager']->take(
    $sb['app']['auth']->guard('otheruser')->user(),
    $sb['manager']->findUserById(2, 'web'),
    'web'
);
$impersonator = $sb['manager']->getImpersonator();
$duringDiffTable = [
    'take_ok' => $takeOk,
    'web_user_id' => $sb['app']['auth']->guard('web')->user()?->getAuthIdentifier(),
    'web_user_table' => $sb['app']['auth']->guard('web')->user()?->getTable(),
    'impersonator_id' => $impersonator?->getAuthIdentifier(),
    'impersonator_name' => $impersonator?->name,
    'impersonator_table' => $impersonator?->getTable(),
    'impersonator_guard' => $sb['manager']->getImpersonatorGuardName(),
    'impersonator_guard_using' => $sb['manager']->getImpersonatorGuardUsingName(),
];
$leaveOk = $sb['manager']->leave();
$managerCases[] = [
    'id' => 'take-and-leave-different-tables',
    'input' => ['from_guard' => 'otheruser', 'from_id' => 1, 'to_guard' => 'web', 'to_id' => 2],
    'expected' => [
        'during' => $duringDiffTable,
        'after_leave' => [
            'leave_ok' => $leaveOk,
            'otheruser_user_id' => $sb['app']['auth']->guard('otheruser')->user()?->getAuthIdentifier(),
            'otheruser_table' => $sb['app']['auth']->guard('otheruser')->user()?->getTable(),
            'web_guard_checked' => $sb['app']['auth']->guard('web')->check(),
        ],
    ],
];

// clear() removes session keys
$sb = makeSandbox();
$sb['session']->put($sb['manager']->getSessionKey(), 1);
$sb['session']->put($sb['manager']->getSessionGuard(), 'web');
$sb['session']->put($sb['manager']->getSessionGuardUsing(), 'admin');
$sb['manager']->clear();
$managerCases[] = [
    'id' => 'clear-removes-session-keys',
    'expected' => [
        'has_session_key' => $sb['session']->has($sb['manager']->getSessionKey()),
        'has_session_guard' => $sb['session']->has($sb['manager']->getSessionGuard()),
        'has_session_guard_using' => $sb['session']->has($sb['manager']->getSessionGuardUsing()),
        'is_impersonating' => $sb['manager']->isImpersonating(),
    ],
];

// Login event clears impersonation keys
$sb = makeSandbox();
$sb['app']['auth']->guard('web')->loginUsingId(1);
$sb['manager']->take($sb['users']['admin'], $sb['users']['member'], 'web');
$sb['events']->dispatch(new Login('web', $sb['users']['member'], false));
$managerCases[] = [
    'id' => 'login-event-clears-impersonation',
    'expected' => [
        'is_impersonating' => $sb['manager']->isImpersonating(),
        'has_session_key' => $sb['session']->has($sb['manager']->getSessionKey()),
        'has_session_guard' => $sb['session']->has($sb['manager']->getSessionGuard()),
        'has_session_guard_using' => $sb['session']->has($sb['manager']->getSessionGuardUsing()),
    ],
];

// Logout event clears impersonation keys
$sb = makeSandbox();
$sb['app']['auth']->guard('web')->loginUsingId(1);
$sb['manager']->take($sb['users']['admin'], $sb['users']['member'], 'web');
$sb['events']->dispatch(new Logout('web', $sb['users']['member']));
$managerCases[] = [
    'id' => 'logout-event-clears-impersonation',
    'expected' => [
        'is_impersonating' => $sb['manager']->isImpersonating(),
        'has_session_key' => $sb['session']->has($sb['manager']->getSessionKey()),
        'has_session_guard' => $sb['session']->has($sb['manager']->getSessionGuard()),
        'has_session_guard_using' => $sb['session']->has($sb['manager']->getSessionGuardUsing()),
    ],
];

// Remember-me cookie preserved across take & leave
$cookieName = 'remember_web_59ba36addc2b2f9401580f014c7f58ea4e30989d';
$cookieVal = '1|tok-admin-initial|hash-admin-v1';
$reqWithCookie = Request::create('https://app.example.test/current', 'GET', [], [
    $cookieName => $cookieVal,
    'unrelated_cookie' => 'keep-me',
]);
$sb = makeSandbox([], $reqWithCookie);
$sb['app']['auth']->guard('web')->loginUsingId(1);
$sb['manager']->take($sb['users']['admin'], $sb['users']['member'], 'web');
$savedInSession = $sb['session']->get(ImpersonateManager::REMEMBER_PREFIX);
// Clear queued forget cookies from quietLogout so we observe what leave() queues
foreach ($sb['cookies']->getQueuedCookies() as $qc) {
    $sb['cookies']->unqueue($qc->getName());
}
$sb['manager']->leave();
$requeued = [];
foreach ($sb['cookies']->getQueuedCookies() as $qc) {
    $requeued[] = ['name' => $qc->getName(), 'value' => $qc->getValue()];
}
$managerCases[] = [
    'id' => 'remember-cookie-preserved-across-take-leave',
    'input' => ['cookie_name' => $cookieName, 'cookie_value' => $cookieVal],
    'expected' => [
        'saved_in_session' => $savedInSession,
        'requeued_on_leave' => $requeued,
        'admin_remember_token' => $sb['users']['admin']->getRememberToken(),
        'member_remember_token' => $sb['users']['member']->getRememberToken(),
    ],
];

// Quiet login & quiet logout directly on SessionGuard
$sb = makeSandbox();
$sb['dispatched'] = [];
$guard = $sb['app']['auth']->guard('web');
$sid0 = $sb['session']->getId();
$guard->quietLogin($sb['users']['admin']);
$sid1 = $sb['session']->getId();
$loggedInId = $guard->user()?->getAuthIdentifier();
$guard->quietLogout();
$loggedOutUser = $guard->user();
$managerCases[] = [
    'id' => 'quiet-login-and-quiet-logout',
    'expected' => [
        'session_id_changed_on_quiet_login' => $sid0 !== $sid1,
        'logged_in_user_id' => $loggedInId,
        'logged_out_user_is_null' => $loggedOutUser === null,
        'admin_remember_token_unchanged' => $sb['users']['admin']->getRememberToken() === 'tok-admin-initial',
        'dispatched_events' => $sb['dispatched'],
    ],
];

// Redirect resolution cases
$sb = makeSandbox(['take_redirect_to' => '/home', 'leave_redirect_to' => '/bye']);
$managerCases[] = [
    'id' => 'redirect-uri',
    'expected' => [
        'take' => $sb['manager']->getTakeRedirectTo(),
        'leave' => $sb['manager']->getLeaveRedirectTo(),
    ],
];

$sb = makeSandbox(['take_redirect_to' => 'back', 'leave_redirect_to' => 'back']);
$managerCases[] = [
    'id' => 'redirect-back-keyword',
    'expected' => [
        'take' => $sb['manager']->getTakeRedirectTo(),
        'leave' => $sb['manager']->getLeaveRedirectTo(),
    ],
];

$sb = makeSandbox(['take_redirect_to' => 'dashboard', 'leave_redirect_to' => 'admin.home']);
$managerCases[] = [
    'id' => 'redirect-named-route',
    'expected' => [
        'take' => $sb['manager']->getTakeRedirectTo(),
        'leave' => $sb['manager']->getLeaveRedirectTo(),
    ],
];

$sb = makeSandbox(['leave_redirect_to' => '/fallback']);
$sb['session']->put('laravel-impersonate:leave_redirect_to', 'admin.home');
$firstLeaveRedirect = $sb['manager']->getLeaveRedirectTo();
$secondLeaveRedirect = $sb['manager']->getLeaveRedirectTo();
$managerCases[] = [
    'id' => 'redirect-leave-session-override',
    'expected' => [
        'first_read' => $firstLeaveRedirect,
        'second_read_after_forget' => $secondLeaveRedirect,
        'session_key_remains' => $sb['session']->has('laravel-impersonate:leave_redirect_to'),
    ],
];

// Custom session keys config
$sb = makeSandbox([
    'session_key' => 'custom_by',
    'session_guard' => 'custom_guard',
    'session_guard_using' => 'custom_guard_using',
    'default_impersonator_guard' => 'admin',
]);
$sb['app']['auth']->guard('admin')->loginUsingId(1);
$sb['manager']->take($sb['users']['admin'], $sb['users']['member'], 'web');
$managerCases[] = [
    'id' => 'custom-session-keys-config',
    'expected' => [
        'session_key' => $sb['manager']->getSessionKey(),
        'session_guard' => $sb['manager']->getSessionGuard(),
        'session_guard_using' => $sb['manager']->getSessionGuardUsing(),
        'default_session_guard' => $sb['manager']->getDefaultSessionGuard(),
        'stored_impersonator_id' => $sb['session']->get('custom_by'),
        'stored_guard' => $sb['session']->get('custom_guard'),
        'stored_guard_using' => $sb['session']->get('custom_guard_using'),
        'is_impersonating' => $sb['manager']->isImpersonating(),
    ],
];

writeJson("$fixturesDir/manager-flows.json", [
    'schema' => 1,
    'cases' => $managerCases,
]);

// =========================================================================
// 3. controller-and-middleware.json
// =========================================================================
$httpCases = [];

// Route registration
$sb = makeSandbox();
$takeRoute = $sb['router']->getRoutes()->getByName('impersonate');
$leaveRoute = $sb['router']->getRoutes()->getByName('impersonate.leave');
$middlewareAliases = $sb['router']->getMiddleware();
$httpCases[] = [
    'id' => 'routes-and-middleware-registered',
    'expected' => [
        'take_route_uri' => $takeRoute?->uri(),
        'take_route_methods' => $takeRoute?->methods(),
        'leave_route_uri' => $leaveRoute?->uri(),
        'leave_route_methods' => $leaveRoute?->methods(),
        'middleware_alias' => $middlewareAliases['impersonate.protect'] ?? null,
    ],
];

function invokeControllerTake(array $sb, int|string $id, ?string $guardName = null): array
{
    $req = $sb['app']['request'];
    $req->setUserResolver(function (?string $g = null) use ($sb) {
        return $sb['app']['auth']->guard($g)->user();
    });
    $controller = new ImpersonateController();
    try {
        $resp = $controller->take($req, $id, $guardName);
        return [
            'status' => $resp->getStatusCode(),
            'location' => $resp->headers->get('Location'),
            'is_impersonating' => $sb['manager']->isImpersonating(),
            'impersonator_id' => $sb['manager']->getImpersonatorId(),
            'current_user_id' => $sb['app']['auth']->guard($guardName ?? $sb['manager']->getDefaultSessionGuard())->user()?->getAuthIdentifier(),
        ];
    } catch (HttpException $e) {
        return [
            'status' => $e->getStatusCode(),
            'location' => null,
            'is_impersonating' => $sb['manager']->isImpersonating(),
            'impersonator_id' => $sb['manager']->getImpersonatorId(),
            'current_user_id' => $sb['app']['auth']->guard($sb['manager']->getCurrentAuthGuardName() ?? 'web')->user()?->getAuthIdentifier(),
        ];
    } catch (ModelNotFoundException $e) {
        return [
            'status' => 404,
            'error' => 'ModelNotFoundException',
            'is_impersonating' => $sb['manager']->isImpersonating(),
        ];
    }
}

function invokeControllerLeave(array $sb): array
{
    $controller = new ImpersonateController();
    try {
        $resp = $controller->leave();
        return [
            'status' => $resp->getStatusCode(),
            'location' => $resp->headers->get('Location'),
            'is_impersonating' => $sb['manager']->isImpersonating(),
            'current_user_id' => $sb['app']['auth']->guard($sb['manager']->getCurrentAuthGuardName() ?? 'web')->user()?->getAuthIdentifier(),
        ];
    } catch (HttpException $e) {
        return [
            'status' => $e->getStatusCode(),
            'location' => null,
            'is_impersonating' => $sb['manager']->isImpersonating(),
            'current_user_id' => $sb['app']['auth']->guard($sb['manager']->getCurrentAuthGuardName() ?? 'web')->user()?->getAuthIdentifier(),
        ];
    }
}

// Controller take: success default redirect
$sb = makeSandbox();
$sb['app']['auth']->guard('web')->loginUsingId(1);
$httpCases[] = [
    'id' => 'controller-take-success-default',
    'input' => ['actor_id' => 1, 'target_id' => 2, 'guard' => null],
    'expected' => invokeControllerTake($sb, 2, null),
];

// Controller take: custom URI redirect
$sb = makeSandbox(['take_redirect_to' => '/dashboard']);
$sb['app']['auth']->guard('web')->loginUsingId(1);
$httpCases[] = [
    'id' => 'controller-take-success-custom-uri',
    'input' => ['actor_id' => 1, 'target_id' => 2, 'take_redirect_to' => '/dashboard'],
    'expected' => invokeControllerTake($sb, 2, 'web'),
];

// Controller take: back redirect
$sb = makeSandbox(['take_redirect_to' => 'back']);
$sb['app']['auth']->guard('web')->loginUsingId(1);
$httpCases[] = [
    'id' => 'controller-take-success-back',
    'input' => ['actor_id' => 1, 'target_id' => 2, 'take_redirect_to' => 'back'],
    'expected' => invokeControllerTake($sb, 2, 'web'),
];

// Controller take: self-impersonation same guard -> 403
$sb = makeSandbox();
$sb['app']['auth']->guard('web')->loginUsingId(1);
$httpCases[] = [
    'id' => 'controller-take-self-same-guard-forbidden',
    'input' => ['actor_guard' => 'web', 'actor_id' => 1, 'target_guard' => 'web', 'target_id' => 1],
    'expected' => invokeControllerTake($sb, 1, 'web'),
];

// Controller take: same ID on different guard -> allowed
$sb = makeSandbox();
$sb['app']['auth']->guard('otheruser')->loginUsingId(1);
$sb['app']['request']->setUserResolver(fn () => $sb['app']['auth']->guard('otheruser')->user());
$controller = new ImpersonateController();
$resp = $controller->take($sb['app']['request'], 1, 'web');
$httpCases[] = [
    'id' => 'controller-take-same-id-other-guard-allowed',
    'input' => ['actor_guard' => 'otheruser', 'actor_id' => 1, 'target_guard' => 'web', 'target_id' => 1],
    'expected' => [
        'status' => $resp->getStatusCode(),
        'location' => $resp->headers->get('Location'),
        'is_impersonating' => $sb['manager']->isImpersonating(),
        'impersonator_guard' => $sb['manager']->getImpersonatorGuardName(),
        'impersonator_guard_using' => $sb['manager']->getImpersonatorGuardUsingName(),
        'web_user_id' => $sb['app']['auth']->guard('web')->user()?->getAuthIdentifier(),
    ],
];

// Controller take: nested impersonation -> 403
$sb = makeSandbox();
$sb['app']['auth']->guard('web')->loginUsingId(1);
$sb['manager']->take($sb['users']['admin'], $sb['users']['member'], 'web');
$httpCases[] = [
    'id' => 'controller-take-nested-forbidden',
    'input' => ['already_impersonating' => true, 'target_id' => 3],
    'expected' => invokeControllerTake($sb, 3, 'web'),
];

// Controller take: actor cannot impersonate -> 403
$sb = makeSandbox();
$sb['app']['auth']->guard('web')->loginUsingId(2);
$httpCases[] = [
    'id' => 'controller-take-cannot-impersonate-forbidden',
    'input' => ['actor_id' => 2, 'target_id' => 1],
    'expected' => invokeControllerTake($sb, 1, 'web'),
];

// Controller take: target cannot be impersonated -> refused, redirect back
$sb = makeSandbox();
$sb['app']['auth']->guard('web')->loginUsingId(1);
$httpCases[] = [
    'id' => 'controller-take-cannot-be-impersonated-refused',
    'input' => ['actor_id' => 1, 'target_id' => 3],
    'expected' => invokeControllerTake($sb, 3, 'web'),
];

// Controller take: target not found -> 404
$sb = makeSandbox();
$sb['app']['auth']->guard('web')->loginUsingId(1);
$httpCases[] = [
    'id' => 'controller-take-target-not-found',
    'input' => ['actor_id' => 1, 'target_id' => 999],
    'expected' => invokeControllerTake($sb, 999, 'web'),
];

// Controller leave: not impersonating -> 403
$sb = makeSandbox();
$sb['app']['auth']->guard('web')->loginUsingId(1);
$httpCases[] = [
    'id' => 'controller-leave-not-impersonating-forbidden',
    'expected' => invokeControllerLeave($sb),
];

// Controller leave: success default redirect
$sb = makeSandbox();
$sb['app']['auth']->guard('web')->loginUsingId(1);
$sb['manager']->take($sb['users']['admin'], $sb['users']['member'], 'web');
$httpCases[] = [
    'id' => 'controller-leave-success-default',
    'expected' => invokeControllerLeave($sb),
];

// Controller leave: success back redirect
$sb = makeSandbox(['leave_redirect_to' => 'back']);
$sb['app']['auth']->guard('web')->loginUsingId(1);
$sb['manager']->take($sb['users']['admin'], $sb['users']['member'], 'web');
$httpCases[] = [
    'id' => 'controller-leave-success-back',
    'expected' => invokeControllerLeave($sb),
];

// Controller leave: session override redirect
$sb = makeSandbox(['leave_redirect_to' => '/']);
$sb['app']['auth']->guard('web')->loginUsingId(1);
$sb['manager']->take($sb['users']['admin'], $sb['users']['member'], 'web');
$sb['session']->put('laravel-impersonate:leave_redirect_to', '/after-leave');
$httpCases[] = [
    'id' => 'controller-leave-success-session-override',
    'expected' => invokeControllerLeave($sb),
];

// Middleware ProtectFromImpersonation: not impersonating -> allowed
$sb = makeSandbox();
$sb['app']['auth']->guard('web')->loginUsingId(2);
$mw = new ProtectFromImpersonation();
$called = false;
$mwResult = $mw->handle($sb['app']['request'], function () use (&$called) {
    $called = true;
    return 'private-content';
});
$httpCases[] = [
    'id' => 'middleware-protect-allows-when-not-impersonating',
    'expected' => [
        'next_called' => $called,
        'body' => $mwResult,
    ],
];

// Middleware ProtectFromImpersonation: impersonating -> blocked (redirect back)
$sb = makeSandbox();
$sb['app']['auth']->guard('web')->loginUsingId(1);
$sb['manager']->take($sb['users']['admin'], $sb['users']['member'], 'web');
$mw = new ProtectFromImpersonation();
$called = false;
$mwResp = $mw->handle($sb['app']['request'], function () use (&$called) {
    $called = true;
    return 'private-content';
});
$httpCases[] = [
    'id' => 'middleware-protect-blocks-when-impersonating',
    'expected' => [
        'next_called' => $called,
        'status' => $mwResp->getStatusCode(),
        'location' => $mwResp->headers->get('Location'),
    ],
];

writeJson("$fixturesDir/controller-and-middleware.json", [
    'schema' => 1,
    'cases' => $httpCases,
]);

// =========================================================================
// 4. model-and-helpers.json
// =========================================================================
$modelCases = [];

// Default trait hooks
$plainUser = new DefaultTraitUser(['id' => 50, 'name' => 'Plain User']);
$modelCases[] = [
    'id' => 'trait-defaults-allow-both',
    'expected' => [
        'can_impersonate' => $plainUser->canImpersonate(),
        'can_be_impersonated' => $plainUser->canBeImpersonated(),
    ],
];

// Custom trait hooks + impersonate / isImpersonated / leaveImpersonation flow
$sb = makeSandbox();
$admin = $sb['users']['admin'];
$member = $sb['users']['member'];
$protected = $sb['users']['protected'];
$sb['app']['auth']->guard('web')->loginUsingId(1);
$beforeImpersonated = $admin->isImpersonated();
$leaveWhenNot = $admin->leaveImpersonation();
$impOk = $admin->impersonate($member, 'web');
$duringImpersonated = $member->isImpersonated();
$leaveOk = $member->leaveImpersonation();
$afterImpersonated = $member->isImpersonated();
$modelCases[] = [
    'id' => 'trait-lifecycle-and-hooks',
    'expected' => [
        'admin_can_impersonate' => $admin->canImpersonate(),
        'member_can_impersonate' => $member->canImpersonate(),
        'member_can_be_impersonated' => $member->canBeImpersonated(),
        'protected_can_be_impersonated' => $protected->canBeImpersonated(),
        'before_is_impersonated' => $beforeImpersonated,
        'leave_when_not_impersonated' => $leaveWhenNot,
        'impersonate_ok' => $impOk,
        'during_is_impersonated' => $duringImpersonated,
        'leave_ok' => $leaveOk,
        'after_is_impersonated' => $afterImpersonated,
    ],
];

// Helpers: guest
$sb = makeSandbox();
$modelCases[] = [
    'id' => 'helpers-guest',
    'expected' => [
        'can_impersonate' => can_impersonate(),
        'can_be_impersonated' => can_be_impersonated($sb['users']['member']),
        'is_impersonating' => is_impersonating(),
    ],
];

// Helpers: authenticated admin (not impersonating)
$sb = makeSandbox();
$sb['app']['auth']->guard('web')->loginUsingId(1);
$modelCases[] = [
    'id' => 'helpers-authenticated-admin',
    'expected' => [
        'can_impersonate' => can_impersonate(),
        'can_impersonate_web' => can_impersonate('web'),
        'can_impersonate_admin_guard' => can_impersonate('admin'),
        'can_be_impersonated_self' => can_be_impersonated($sb['users']['admin']),
        'can_be_impersonated_member' => can_be_impersonated($sb['users']['member']),
        'can_be_impersonated_protected' => can_be_impersonated($sb['users']['protected']),
        'is_impersonating' => is_impersonating(),
    ],
];

// Helpers: authenticated member (cannot impersonate)
$sb = makeSandbox();
$sb['app']['auth']->guard('web')->loginUsingId(2);
$modelCases[] = [
    'id' => 'helpers-authenticated-member',
    'expected' => [
        'can_impersonate' => can_impersonate(),
        'can_be_impersonated_admin' => can_be_impersonated($sb['users']['admin']),
        'is_impersonating' => is_impersonating(),
    ],
];

// Helpers: while impersonating
$sb = makeSandbox();
$sb['app']['auth']->guard('web')->loginUsingId(1);
$sb['manager']->take($sb['users']['admin'], $sb['users']['member'], 'web');
$modelCases[] = [
    'id' => 'helpers-while-impersonating',
    'expected' => [
        'can_impersonate' => can_impersonate(),
        'can_be_impersonated_member' => can_be_impersonated($sb['users']['member']),
        'is_impersonating' => is_impersonating(),
        'is_impersonating_web' => is_impersonating('web'),
        'is_impersonating_admin_guard' => is_impersonating('admin'),
    ],
];

// Blade directives compilation
$sb = makeSandbox();
$modelCases[] = [
    'id' => 'blade-directives-compile',
    'expected' => [
        'impersonating' => $sb['blade']->compileString('@impersonating("web") yes @endImpersonating'),
        'can_impersonate' => $sb['blade']->compileString('@canImpersonate("web") yes @endCanImpersonate'),
        'can_be_impersonated' => $sb['blade']->compileString('@canBeImpersonated($user, "web") yes @endCanBeImpersonated'),
    ],
];

writeJson("$fixturesDir/model-and-helpers.json", [
    'schema' => 1,
    'cases' => $modelCases,
]);

// =========================================================================
// 5. manifest.json (provenance)
// =========================================================================
$lock = json_decode((string) file_get_contents(__DIR__ . '/composer.lock'), true, 512, JSON_THROW_ON_ERROR);
$trackedPackages = [
    'lab404/laravel-impersonate',
    'laravel/framework',
    'symfony/http-foundation',
];
$packages = [];
foreach ($lock['packages'] as $pkg) {
    if (in_array($pkg['name'], $trackedPackages, true)) {
        $packages[$pkg['name']] = $pkg['version'];
    }
}
ksort($packages);

$files = [
    'config-defaults.json' => count($configCases),
    'manager-flows.json' => count($managerCases),
    'controller-and-middleware.json' => count($httpCases),
    'model-and-helpers.json' => count($modelCases),
];

writeJson("$fixturesDir/manifest.json", [
    'format_version' => 1,
    'generator' => 'conformance/php/generate.php',
    'php' => PHP_VERSION,
    'packages' => $packages,
    'files' => $files,
    'total_cases' => array_sum($files),
]);

echo "Generated " . array_sum($files) . " fixtures across " . count($files) . " files.\n";
