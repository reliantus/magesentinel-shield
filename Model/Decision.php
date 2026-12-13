<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model;

class Decision
{
    public function __construct(
        public readonly int $statusCode,
        public readonly string $ruleId,
        public readonly string $reference,
        public readonly int $retryAfter = 0
    ) {
    }
}
