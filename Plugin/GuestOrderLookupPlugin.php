<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Plugin;

use Magento\Customer\Model\Context as CustomerContext;
use Magento\Framework\App\Http\Context as HttpContext;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\Controller\Result\RedirectFactory;
use Magento\Framework\Message\ManagerInterface;
use Magento\Sales\Helper\Guest;
use ReliantUs\MageSentinelShield\Model\ClientIp;
use ReliantUs\MageSentinelShield\Model\Config;
use ReliantUs\MageSentinelShield\Model\GuestOrder\LookupHandler;

/**
 * "Email link" mode for Magento's guest order lookup (Orders and Returns).
 *
 * Magento shows the order to anyone who types a matching number, last name and email/ZIP. Here the visitor never
 * gets order data from the form: the same neutral answer is returned whether or not the details match, and a
 * signed link is emailed to the address on the order. Guessing therefore reveals nothing and needs the inbox.
 *
 * Every sales/guest/* controller calls Guest::loadValidOrder, so intercepting it closes all of them at once.
 */
class GuestOrderLookupPlugin
{
    public function __construct(
        private readonly Config $config,
        private readonly LookupHandler $handler,
        private readonly HttpContext $httpContext,
        private readonly RedirectFactory $redirectFactory,
        private readonly ManagerInterface $messageManager,
        private readonly ClientIp $clientIp
    ) {
    }

    public function aroundLoadValidOrder(Guest $subject, callable $proceed, RequestInterface $request)
    {
        if (!$this->config->isGuestOrderEmailLinkEnabled()
            || $this->httpContext->getValue(CustomerContext::CONTEXT_AUTH)
            || !method_exists($request, 'getPostValue')
        ) {
            return $proceed($request);
        }
        $input = self::extractInput((array)$request->getPostValue());
        if ($input === null) {
            return $proceed($request); // no lookup form data: Magento falls back to the visitor's own cookie
        }

        $this->handler->schedule($input, $this->clientIp->resolve($request));
        $this->messageManager->addSuccessMessage((string)__(
            'If the details you entered match an order, we have emailed a secure link to the address on that order. '
            . 'The link expires in %1 minutes. Please also check your spam folder.',
            $this->config->getGuestOrderLinkMinutes()
        ));
        return $this->redirectFactory->create()->setPath('sales/guest/form');
    }

    /**
     * Same completeness rules as Magento: number, last name, and the email or ZIP matching the chosen type.
     *
     * @return array{order_id: string, lastname: string, type: string, email: string, zip: string}|null
     */
    public static function extractInput(array $post): ?array
    {
        $value = static fn (string $key): string => is_string($post[$key] ?? null) ? trim($post[$key]) : '';
        $input = [
            'order_id' => $value('oar_order_id'),
            'lastname' => $value('oar_billing_lastname'),
            'type' => $value('oar_type'),
            'email' => $value('oar_email'),
            'zip' => $value('oar_zip'),
        ];
        if ($input['order_id'] === '' || $input['lastname'] === '' || !in_array($input['type'], ['email', 'zip'], true)
            || ($input['type'] === 'email' && $input['email'] === '') || ($input['type'] === 'zip' && $input['zip'] === '')
        ) {
            return null;
        }
        return $input;
    }
}
