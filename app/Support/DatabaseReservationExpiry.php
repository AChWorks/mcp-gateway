<?php

namespace App\Support;

use Illuminate\Database\MySqlConnection;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;

/** Representability of the existing whole-second durable TIMESTAMP leases. */
final class DatabaseReservationExpiry
{
    public static function after(Carbon $stamp, int $seconds): ?Carbon
    {
        if ($seconds < 1 || $stamp->getTimestamp() > PHP_INT_MAX - $seconds) {
            return null;
        }

        $expiry = $stamp->copy()->setTimestamp($stamp->getTimestamp() + $seconds);
        // Keep the existing sortable, four-digit-year journal format.
        if (strlen($expiry->format('Y')) !== 4) {
            return null;
        }

        $connection = DB::connection();
        if ($connection instanceof MySqlConnection) {
            $literal = $expiry->toDateTimeString();
            // Ask the actual write session to interpret the same literal
            // Laravel will persist. MariaDB UNIX_TIMESTAMP follows its
            // installed TIMESTAMP range (2038 or 2106, including platform
            // differences). MySQL's function can extend beyond its COLUMN
            // range on 64-bit builds, so also honor that intrinsic bound.
            $converted = $connection->selectOne(
                "SELECT UNIX_TIMESTAMP(?) AS epoch, DATE_FORMAT(FROM_UNIXTIME(UNIX_TIMESTAMP(?)), '%Y-%m-%d %H:%i:%s') AS roundtrip",
                [$literal, $literal], false,
            );
            $epoch = $converted->epoch ?? null;
            if (! is_numeric($epoch) || (int) $epoch < 1
                || (! $connection->isMaria() && (int) $epoch > 2147483647)
                || ($converted->roundtrip ?? null) !== $literal) {
                return null;
            }
        }

        return $expiry;
    }
}
