<?php

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Library exceptions are caught by the application and never rendered.


namespace Aegivorn\Security\ThirdParty\WebAuthn\Attestation\Format;

if ( ! defined( 'ABSPATH' ) ) { exit; }
use Aegivorn\Security\ThirdParty\WebAuthn\Attestation\AuthenticatorData;
use Aegivorn\Security\ThirdParty\WebAuthn\WebAuthnException;

class None extends FormatBase {


    public function __construct($AttestionObject, AuthenticatorData $authenticatorData) {
        parent::__construct($AttestionObject, $authenticatorData);
    }


    /*
     * returns the key certificate in PEM format
     * @return string
     */
    public function getCertificatePem() {
        return null;
    }

    /**
     * @param string $clientDataHash
     */
    public function validateAttestation($clientDataHash) {
        return true;
    }

    /**
     * validates the certificate against root certificates.
     * Format 'none' does not contain any ca, so always false.
     * @param array $rootCas
     * @return boolean
     * @throws WebAuthnException
     */
    public function validateRootCertificate($rootCas) {
        return false;
    }
}
