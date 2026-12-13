<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Inspector;

class InspectionResult
{
    /**
     * @param array<int, array{id:string, category:string, score:int, surface:string, description:string}> $matches
     */
    public function __construct(private readonly array $matches = [])
    {
    }

    /** @return array<int, array{id:string, category:string, score:int, surface:string, description:string}> */
    public function getMatches(): array
    {
        return $this->matches;
    }

    public function getScore(): int
    {
        return (int)array_sum(array_column($this->matches, 'score'));
    }

    public function hasMatches(): bool
    {
        return $this->matches !== [];
    }

    public function getPrimaryRuleId(): string
    {
        if (!$this->matches) {
            return '';
        }
        $sorted = $this->matches;
        usort($sorted, static fn ($a, $b) => $b['score'] <=> $a['score']);
        return $sorted[0]['id'];
    }

    public function getPrimaryCategory(): string
    {
        foreach ($this->matches as $match) {
            if ($match['id'] === $this->getPrimaryRuleId()) {
                return $match['category'];
            }
        }
        return '';
    }
}
