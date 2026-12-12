<?php

declare(strict_types=1);

namespace App\Support\Updater;

use RuntimeException;

/** Operator-facing diagnostic with deliberately non-sensitive text. */
final class UpdateFailure extends RuntimeException {}
