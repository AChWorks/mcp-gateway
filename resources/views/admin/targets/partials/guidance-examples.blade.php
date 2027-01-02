<div class="guidance-examples" data-guidance-examples hidden>
    <select aria-label="{{ __('AI guidance examples') }}">
        <option value="">{{ __('Choose an example…') }}</option>
        <option value="Production server with active services. Read-only inspection is allowed. Before each change, explain the impact and wait for my explicit approval of that specific action. Do not reuse earlier approvals. If unsure, stop and ask.">{{ __('Production · approval per change') }}</option>
        <option value="Inspect configuration, logs and service health without making changes. Report the likely cause, supporting evidence and recommended next steps. Redact secrets.">{{ __('Read-only diagnostics') }}</option>
        <option value="For maintenance, identify affected services, check backups and explain the rollback plan. Ask before downtime. Verify service health after each change and report the result.">{{ __('Maintenance and updates') }}</option>
        <option value="Use this isolated development environment for implementation and testing. Keep changes within the assigned project, test failure cases and remove temporary fixtures. Ask before publishing or touching production.">{{ __('Development and testing') }}</option>
    </select>
    <button type="button" class="button button-secondary" disabled>{{ __('Use example') }}</button>
</div>
