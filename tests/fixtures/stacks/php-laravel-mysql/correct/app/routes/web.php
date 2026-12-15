<?php
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Log;

Route::middleware('auth')->group(function () {
    Route::get('/patients/{id}', [PatientController::class, 'show']);
});

Route::get('/health', fn () => 'ok');
