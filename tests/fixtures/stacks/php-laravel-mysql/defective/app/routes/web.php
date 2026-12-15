<?php
use Illuminate\Support\Facades\Route;

Route::get('/patients/{id}', [PatientController::class, 'show']);
Route::get('/health', fn () => 'ok');
