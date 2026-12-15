<?php
namespace App\Http\Controllers;

use Illuminate\Support\Facades\Log;

class PatientController
{
    public function show(int $id)
    {
        Log::info('patient read', ['patient_id' => $id]);
        return response()->json(['id' => $id]);
    }
}
