<?php

namespace App\Infrastructure\Connectors\GenericRest;

use App\Infrastructure\Http\SafeHttpResponse;
use Closure;

/** Request-local credential and the exact grant that authorized it. */
final readonly class RestOAuthAuthorization
{
    /** @param list<string> $additionalSecrets
     * @param  Closure():void  $guard
     * @param  Closure(SafeHttpResponse):void  $observe
     */
    public function __construct(public RestAuthentication $auth, public array $additionalSecrets,
        public Closure $guard, public Closure $observe) {}
}
