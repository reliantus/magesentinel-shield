<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Integrity\Check;

/**
 * New admin accounts, e-mail changes (account takeover) and role changes (privilege escalation).
 */
class AdminUsers extends AbstractDbCheck
{
    public function getCode(): string
    {
        return 'admin_users';
    }

    public function getLabel(): string
    {
        return 'Admin accounts and roles';
    }

    public function run(): array
    {
        $connection = $this->connection();
        $select = $connection->select()
            ->from(['u' => $this->table('admin_user')], ['user_id', 'username', 'email', 'is_active'])
            ->joinLeft(
                ['r' => $this->table('authorization_role')],
                "r.user_id = u.user_id AND r.user_type = '2'",
                ['parent_id']
            );
        $items = [];
        foreach ($connection->fetchAll($select) as $row) {
            $items['user:' . $row['user_id']] = [
                'hash' => hash('sha256', implode('|', [$row['username'], $row['email'], $row['is_active'], $row['parent_id']])),
                'label' => sprintf('admin #%s %s <%s> active=%s role=%s',
                    $row['user_id'], $row['username'], $row['email'], $row['is_active'], $row['parent_id']),
            ];
        }
        return ['items' => $items, 'suspicious' => []];
    }
}
