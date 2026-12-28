<?php

namespace App\Infrastructure\OAuth;

use Carbon\CarbonImmutable;

enum PersonalTokenLifetime: string
{
    case ThreeHours = '3h';
    case OneDay = '1d';
    case ThreeDays = '3d';
    case SevenDays = '7d';
    case OneMonth = '1m';
    case ThreeMonths = '3m';
    case SixMonths = '6m';
    case OneYear = '1y';
    case Never = 'never';

    public function label(): string
    {
        return match ($this) {
            self::ThreeHours => __('3 hours'),
            self::OneDay => __('1 day'),
            self::ThreeDays => __('3 days'),
            self::SevenDays => __('7 days'),
            self::OneMonth => __('1 month'),
            self::ThreeMonths => __('3 months'),
            self::SixMonths => __('6 months'),
            self::OneYear => __('1 year'),
            self::Never => __('Never'),
        };
    }

    public function expiry(CarbonImmutable $start): ?CarbonImmutable
    {
        return match ($this) {
            self::ThreeHours => $start->addHours(3),
            self::OneDay => $start->addDay(),
            self::ThreeDays => $start->addDays(3),
            self::SevenDays => $start->addDays(7),
            self::OneMonth => $start->addMonthNoOverflow(),
            self::ThreeMonths => $start->addMonthsNoOverflow(3),
            self::SixMonths => $start->addMonthsNoOverflow(6),
            self::OneYear => $start->addYearNoOverflow(),
            self::Never => null,
        };
    }
}
