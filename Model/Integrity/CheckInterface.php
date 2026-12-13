<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Integrity;

interface CheckInterface
{
    public function getCode(): string;

    public function getLabel(): string;

    /**
     * @return array{items: array<string, array{hash:string,label:string}>, suspicious: string[]}
     *         items: drift-tracked fingerprints keyed by a stable id; suspicious: findings reported on every run
     */
    public function run(): array;

    /** Whether newly appearing items are reported (false: only content changes/removals are). */
    public function reportsNewItems(): bool;
}
