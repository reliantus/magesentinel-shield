<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Plugin;

use Magento\Sales\Block\Widget\Guest\Form;
use PHPUnit\Framework\TestCase;
use ReliantUs\MageSentinelShield\Plugin\GuestFormCaptchaPlugin;

class GuestFormCaptchaPluginTest extends TestCase
{
    private const HTML = '<form id="f"><fieldset>x</fieldset><div class="actions-toolbar"><button>Go</button></div></form>';

    private function form(string $captchaHtml): Form
    {
        $form = $this->createStub(Form::class);
        $form->method('getChildHtml')->willReturn($captchaHtml);
        return $form;
    }

    public function testCaptchaIsPlacedInsideTheFormAboveTheButton(): void
    {
        $html = (new GuestFormCaptchaPlugin())->afterToHtml($this->form('<div id="captcha"></div>'), self::HTML);
        $this->assertSame(
            '<form id="f"><fieldset>x</fieldset><div id="captcha"></div><div class="actions-toolbar"><button>Go</button></div></form>',
            $html
        );
    }

    public function testFallsBackToTheEndOfTheFormWhenTheMarkupWasCustomised(): void
    {
        $html = (new GuestFormCaptchaPlugin())->afterToHtml($this->form('<c/>'), '<form><input></form>');
        $this->assertSame('<form><input><c/></form>', $html);
    }

    public function testNothingChangesWithoutACaptchaBlock(): void
    {
        $this->assertSame(self::HTML, (new GuestFormCaptchaPlugin())->afterToHtml($this->form(''), self::HTML));
        $this->assertSame('<p>no form</p>', (new GuestFormCaptchaPlugin())->afterToHtml($this->form('<c/>'), '<p>no form</p>'));
    }
}
