<?php

namespace Tests\Unit;

use App\Support\TargetFormInput;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class WebTargetFormInputTest extends TestCase
{
    public function test_redacted_endpoint_cannot_replay_its_tls_setting_on_another_url(): void
    {
        $fields = ['mcp_endpoint_url', 'mcp_verify_tls'];
        $request = Request::create('/', 'POST', ['mcp_endpoint_url' => 'https://other.example/mcp?key=private', 'mcp_verify_tls' => '0']);
        self::assertSame([], TargetFormInput::replayable($request, $fields));
        $request->merge(['mcp_endpoint_url' => 'https://other.example/mcp']);
        self::assertSame($request->all(), TargetFormInput::replayable($request, $fields));
    }

    public function test_native_edit_resets_an_inherited_opt_out_only_when_origin_changes(): void
    {
        $request = Request::create('/', 'POST', [
            'rest_verify_tls_origin' => TargetFormInput::originKey('https://API.example/v1'),
            'rest_verify_tls' => '0',
            'rest_base_url' => 'https://api.example:443/v2',
        ]);
        TargetFormInput::resetMovedPreferences($request);
        self::assertSame('0', $request->input('rest_verify_tls'));
        $request->merge(['rest_base_url' => 'https://api.example:4040/v2']);
        TargetFormInput::resetMovedPreferences($request);
        self::assertSame('1', $request->input('rest_verify_tls'));
    }
}
